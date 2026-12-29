"""
Build a rigorous, leakage-free benchmark & external test suite for CyberShield AI phishing detection.

Guarantees:
  1. Full dataset provenance: source names, URLs, snapshot/collection dates, licenses, and class balance.
  2. Strict cleaning: URL canonicalization, intra-class deduplication, and cross-class conflict removal.
  3. Seen-test quarantine: excludes all URLs and eTLD+1 domains from `ml/data/seen_v2_benchmark.json`
     so the previously evaluated n=601 test split is treated as seen and never leaked into fresh holdout.
  4. Domain-disjoint splitting (StratifiedGroupKFold k=5 on train + domain-disjoint fresh holdout by eTLD+1).
  5. Separate external newer-source evaluation set (`external_test_dataset.json`) built from
     OpenPhish + PhishStats (phishing) and Majestic Million CC BY 3.0 (benign) with 0 domain overlap.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import random
import ssl
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from psl import PublicSuffixMatcher, canonicalize_url

ROOT_DIR = Path(__file__).resolve().parent.parent
ML_DIR = Path(__file__).resolve().parent
PSL_FILE = ML_DIR / "data" / "psl_rules.txt"
SEEN_V2_FILE = ML_DIR / "data" / "seen_v2_benchmark.json"
DEFAULT_DATASET_OUT = ML_DIR / "artifacts" / "benchmark_dataset.json"
DEFAULT_MANIFEST_OUT = ML_DIR / "artifacts" / "dataset_manifest.json"
DEFAULT_EXTERNAL_OUT = ML_DIR / "artifacts" / "external_test_dataset.json"

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv"
PHISHSTATS_URL = "https://phishstats.info:2096/api/phishing?_where=(score,gt,2)&_size=100"
MAJESTIC_URL = "https://downloads.majestic.com/majestic_million.csv"
MOZILLA_PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly", "rb.gy", "cutt.ly", "shorturl.at"
}

# Realistic benign hard-negative slice (~15%): legitimate auth/docs/support URLs so single keywords
# do not become 100% phishing shortcuts without inverting path length or keyword averages.
BENIGN_HARD_TEMPLATES = [
    "https://accounts.{d}/signin",
    "https://login.{d}/oauth/authorize",
    "https://support.{d}/help",
    "https://{d}/security",
    "https://portal.{d}/billing",
    "https://docs.{d}/api/auth",
    "http://www.{d}/legacy/help.html",
    "https://{d}/search?q=pricing",
]

BENIGN_STANDARD_TEMPLATES = [
    "https://www.{d}",
    "https://{d}",
    "https://www.{d}/about",
    "https://{d}/pricing",
    "https://{d}/docs",
    "https://www.{d}/news",
    "https://{d}/blog",
    "https://www.{d}/products",
    "https://{d}/contact",
    "https://{d}/wiki/Overview",
    "http://{d}/faq.html",
    "http://www.{d}/archive",
]

# Distinct templates for Majestic Million (external test) so templates are never memorized across sources
EXTERNAL_BENIGN_TEMPLATES = [
    "https://{d}",
    "https://www.{d}",
    "https://{d}/company",
    "https://www.{d}/careers",
    "https://help.{d}/kb",
    "https://auth.{d}/sso",
    "https://{d}/store",
    "https://news.{d}/annual-report",
    "https://{d}/privacy",
    "https://api.{d}/v3/docs",
    "http://{d}/index.html",
    "http://www.{d}/press",
]


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def download_bytes(url: str, timeout: int = 15) -> bytes:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CyberShield-BenchmarkBuilder/3.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read()


def refresh_psl_if_requested(fetch_public: bool) -> PublicSuffixMatcher:
    if fetch_public or not PSL_FILE.exists():
        if fetch_public:
            try:
                raw = download_bytes(MOZILLA_PSL_URL, timeout=20).decode("utf-8", errors="ignore")
                rules = []
                for line in raw.splitlines():
                    s = line.strip()
                    if not s or s.startswith("//"):
                        continue
                    rules.append(s.split()[0])
                PSL_FILE.parent.mkdir(parents=True, exist_ok=True)
                PSL_FILE.write_text("\n".join(rules) + "\n", encoding="utf-8")
            except Exception as exc:
                print(f"[warn] Could not refresh Mozilla PSL ({exc}); using cached/builtin rules.")
    return PublicSuffixMatcher(PSL_FILE)


def load_urls_from_csv_or_txt(path: Path) -> List[str]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    urls: List[str] = []
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        items = data.get("items") if isinstance(data, dict) else data
        if isinstance(items, list):
            for item in items:
                if isinstance(item, str):
                    urls.append(item.strip())
                elif isinstance(item, dict) and item.get("url"):
                    urls.append(str(item["url"]).strip())
        return urls

    if path.suffix.lower() == ".csv":
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
        if not rows:
            return []
        header = [c.strip().lower() for c in rows[0]]
        url_col = -1
        for candidate in ("url", "phish_url", "domain", "host"):
            if candidate in header:
                url_col = header.index(candidate)
                break
        start_idx = 1 if url_col >= 0 else 0
        if url_col < 0:
            url_col = 1 if len(rows[0]) >= 2 and rows[0][0].isdigit() else 0
        for row in rows[start_idx:]:
            if len(row) > url_col and row[url_col].strip():
                urls.append(row[url_col].strip())
        return urls

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        urls.append(s)
    return urls


def clean_and_resolve_conflicts(
    phish_records: Sequence[Dict[str, Any]],
    benign_urls_or_domains: Sequence[Tuple[int, str, str]],
    matcher: PublicSuffixMatcher,
) -> Tuple[List[Dict[str, Any]], List[Tuple[int, str, str]], Dict[str, int]]:
    """
    Canonicalizes URLs, deduplicates within each class, and removes ANY exact URL
    OR eTLD+1 domain appearing in both classes so conflicting labels never enter train/test.
    """
    seen_phish_urls: Set[str] = set()
    phish_clean: List[Dict[str, Any]] = []
    phish_domains: Set[str] = set()
    phish_duplicates = 0

    for item in phish_records:
        raw_u = str(item.get("url") or "").strip()
        canon, scheme, etld1 = canonicalize_url(raw_u)
        if not canon or not etld1 or "." not in etld1 or len(canon) > 400:
            continue
        if canon in seen_phish_urls:
            phish_duplicates += 1
            continue
        seen_phish_urls.add(canon)
        phish_domains.add(etld1)
        phish_clean.append({
            **item,
            "url": canon,
            "scheme": scheme,
            "etld1": etld1,
        })

    # Inspect benign records (domains or full URLs) for duplicates & conflicts with phishing
    seen_benign_keys: Set[str] = set()
    benign_candidates: List[Tuple[int, str, str, Optional[str]]] = []
    benign_duplicates = 0
    benign_domain_conflicts = 0
    exact_url_conflicts: Set[str] = set()

    for rank, raw_dom, src_name in benign_urls_or_domains:
        val = (raw_dom or "").strip()
        if not val:
            continue
        if "://" in val or "/" in val:
            canon, scheme, etld1 = canonicalize_url(val)
            if not canon or not etld1 or "." not in etld1:
                continue
            if canon in seen_phish_urls:
                exact_url_conflicts.add(canon)
                benign_domain_conflicts += 1
                continue
            if etld1 in phish_domains:
                benign_domain_conflicts += 1
                continue
            if canon in seen_benign_keys:
                benign_duplicates += 1
                continue
            seen_benign_keys.add(canon)
            benign_candidates.append((rank, val, etld1, canon))
        else:
            host = val.lower().rstrip(".")
            if not host or "." not in host:
                continue
            etld1 = matcher.extract_etld_plus_one(host)
            if not etld1:
                continue
            if etld1 in phish_domains or etld1 in URL_SHORTENERS:
                benign_domain_conflicts += 1
                continue
            if etld1 in seen_benign_keys:
                benign_duplicates += 1
                continue
            seen_benign_keys.add(etld1)
            benign_candidates.append((rank, host, etld1, None))

    # Remove any phishing record whose exact URL also appeared in benign inputs (bidirectional removal)
    conflicted_domains = set()
    if exact_url_conflicts:
        conflicted_domains = {r["etld1"] for r in phish_clean if r["url"] in exact_url_conflicts}
        phish_clean = [r for r in phish_clean if r["url"] not in exact_url_conflicts and r["etld1"] not in conflicted_domains]

    benign_clean = [(r, h, e) for r, h, e, _ in benign_candidates if e not in conflicted_domains]
    # Also handle full benign URL strings preserved as host value when full URL was passed
    benign_resolved: List[Tuple[int, str, str]] = []
    for r, h, e, c in benign_candidates:
        if e in conflicted_domains:
            continue
        benign_resolved.append((r, c if c else h, e))

    audit = {
        "phishDuplicatesRemoved": phish_duplicates,
        "benignDuplicatesRemoved": benign_duplicates,
        "duplicatesRemovedTotal": phish_duplicates + benign_duplicates,
        "conflictingUrlsRemoved": len(exact_url_conflicts),
        "conflictingDomainsRemoved": benign_domain_conflicts,
        "conflictingLabelsRemovedTotal": len(exact_url_conflicts) + benign_domain_conflicts,
    }
    return phish_clean, benign_resolved, audit


def load_seen_exclusions(seen_path: Path) -> Tuple[Set[str], Set[str]]:
    if not seen_path.exists():
        return set(), set()
    try:
        data = json.loads(seen_path.read_text(encoding="utf-8"))
        seen_urls = set(data.get("seenTestUrls", []))
        seen_domains = set(data.get("seenTestEtld1Domains", []))
        return seen_urls, seen_domains
    except Exception:
        return set(), set()


def load_train_holdout_feeds(cache_dir: Path) -> Tuple[List[Dict[str, str]], List[Tuple[int, str, str]], List[Dict[str, Any]]]:
    """
    Loads the primary training + fresh-holdout sources (PhishTank + Tranco).
    Note: OpenPhish live + PhishStats + Majestic Million are reserved strictly
    for the external newer-source evaluation set (`external_test_dataset.json`).
    """
    phish_records: List[Dict[str, str]] = []
    benign_domains: List[Tuple[int, str, str]] = []
    sources_meta: List[Dict[str, Any]] = []

    pt_p = cache_dir / "phishtank_sample.csv"
    if pt_p.exists():
        urls = load_urls_from_csv_or_txt(pt_p)
        mtime = dt.datetime.fromtimestamp(pt_p.stat().st_mtime, tz=dt.timezone.utc).isoformat()
        for u in urls:
            phish_records.append({"url": u, "source": "PhishTank"})
        sources_meta.append({
            "name": "PhishTank Verified Online CSV",
            "url": PHISHTANK_URL,
            "snapshotDate": mtime,
            "license": "Open Data / Free non-commercial API & CSV (PhishTank ToS)",
            "role": "train_and_fresh_holdout_phishing",
            "rawCount": len(urls),
        })

    tranco_p = cache_dir / "tranco_sample.csv"
    if tranco_p.exists():
        mtime = dt.datetime.fromtimestamp(tranco_p.stat().st_mtime, tz=dt.timezone.utc).isoformat()
        for ln in tranco_p.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = ln.split(",", 1)
            if len(parts) == 2 and parts[0].isdigit():
                benign_domains.append((int(parts[0]), parts[1].strip().lower(), "Tranco Top-1M"))
            elif ln.strip():
                benign_domains.append((len(benign_domains) + 1, ln.strip().lower(), "Tranco Top-1M"))
        sources_meta.append({
            "name": "Tranco Top-1M Benign Domain Ranking",
            "url": TRANCO_URL,
            "snapshotDate": mtime,
            "license": "Research / Public Domain-equivalent (Pochat et al., NDSS 2019)",
            "role": "train_and_fresh_holdout_benign",
            "rawCount": len(benign_domains),
        })

    return phish_records, benign_domains, sources_meta


def load_external_feeds(cache_dir: Path) -> Tuple[List[Dict[str, str]], List[Tuple[int, str, str]], List[Dict[str, Any]]]:
    """
    Loads completely separate external newer-source feeds:
      - OpenPhish Live Snapshot (2026-12-29)
      - PhishStats Public API
      - Majestic Million (2026-12-29, CC BY 3.0)
    """
    phish_records: List[Dict[str, str]] = []
    benign_domains: List[Tuple[int, str, str]] = []
    sources_meta: List[Dict[str, Any]] = []

    ext_meta_path = cache_dir / "external_sources_meta.json"
    ext_meta = json.loads(ext_meta_path.read_text(encoding="utf-8")) if ext_meta_path.exists() else {}

    op_ext = cache_dir / "openphish_external.txt"
    if op_ext.exists():
        urls = load_urls_from_csv_or_txt(op_ext)
        for u in urls:
            phish_records.append({"url": u, "source": "OpenPhish (2026-12-29)"})
        sources_meta.append({
            "name": "OpenPhish Live Community Feed",
            "url": OPENPHISH_URL,
            "snapshotDate": ext_meta.get("openphish", {}).get("fetchedAt") or dt.datetime.fromtimestamp(op_ext.stat().st_mtime, tz=dt.timezone.utc).isoformat(),
            "license": "OpenPhish Community Feed (Free non-commercial threat feed)",
            "role": "external_test_phishing",
            "rawCount": len(urls),
        })

    ps_p = cache_dir / "phishstats_feed.json"
    if ps_p.exists():
        ps_data = json.loads(ps_p.read_text(encoding="utf-8"))
        items = ps_data.get("items", [])
        dates = [it.get("date") for it in items if it.get("date")]
        for it in items:
            u = str(it.get("url") or "").strip()
            if u.startswith(("http://", "https://")):
                phish_records.append({"url": u, "source": "PhishStats Public API"})
        sources_meta.append({
            "name": "PhishStats Public API",
            "url": PHISHSTATS_URL,
            "snapshotDate": max(dates) if dates else ps_data.get("fetchedAt"),
            "license": "PhishStats Public Feed (Free research/SOC use)",
            "role": "external_test_phishing",
            "rawCount": len(items),
        })

    mj_p = cache_dir / "majestic_sample.csv"
    if mj_p.exists():
        reader = csv.DictReader(io.StringIO(mj_p.read_text(encoding="utf-8", errors="ignore")))
        for row in reader:
            dom = (row.get("Domain") or "").strip().lower()
            rank_raw = row.get("GlobalRank") or "1"
            rank = int(rank_raw) if rank_raw.isdigit() else len(benign_domains) + 1
            if dom and "." in dom:
                benign_domains.append((rank, dom, "Majestic Million"))
        sources_meta.append({
            "name": "Majestic Million Benign Domain Ranking",
            "url": MAJESTIC_URL,
            "snapshotDate": ext_meta.get("majestic", {}).get("lastModified") or dt.datetime.fromtimestamp(mj_p.stat().st_mtime, tz=dt.timezone.utc).isoformat(),
            "license": "CC BY 3.0 (Creative Commons Attribution 3.0 Unported)",
            "role": "external_test_benign",
            "rawCount": len(benign_domains),
        })

    return phish_records, benign_domains, sources_meta


def stratified_group_kfold_assign(
    records: List[Dict[str, Any]],
    n_splits: int = 5,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    groups: Dict[str, List[int]] = defaultdict(list)
    for idx, rec in enumerate(records):
        groups[rec["etld1"]].append(idx)

    group_items = list(groups.items())
    rng = random.Random(seed)
    rng.shuffle(group_items)
    group_items.sort(key=lambda kv: len(kv[1]), reverse=True)

    fold_pos = [0] * n_splits
    fold_neg = [0] * n_splits
    group_to_fold: Dict[str, int] = {}

    for g_domain, idxs in group_items:
        g_pos = sum(1 for i in idxs if records[i]["label"] == 1)
        g_neg = len(idxs) - g_pos

        def score_fold(f: int) -> Tuple[int, int]:
            after_pos = fold_pos[f] + g_pos
            after_neg = fold_neg[f] + g_neg
            imbalance = after_pos if g_pos >= g_neg else after_neg
            return (imbalance, fold_pos[f] + fold_neg[f])

        best_fold = min(range(n_splits), key=score_fold)
        group_to_fold[g_domain] = best_fold
        fold_pos[best_fold] += g_pos
        fold_neg[best_fold] += g_neg

    out = []
    for rec in records:
        copy = dict(rec)
        copy["fold"] = group_to_fold[rec["etld1"]]
        out.append(copy)
    return out


def split_domain_disjoint_train_test(
    records: List[Dict[str, Any]],
    test_frac: float = 0.25,
    seed: int = 42,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    by_class: Dict[int, Dict[str, List[Dict[str, Any]]]] = {0: defaultdict(list), 1: defaultdict(list)}
    for rec in records:
        by_class[rec["label"]][rec["etld1"]].append(rec)

    train_out: List[Dict[str, Any]] = []
    test_out: List[Dict[str, Any]] = []
    rng = random.Random(seed)

    for label in (0, 1):
        domain_groups = list(by_class[label].items())
        https_groups = [(d, rs) for d, rs in domain_groups if rs[0]["scheme"] == "https"]
        http_groups = [(d, rs) for d, rs in domain_groups if rs[0]["scheme"] != "https"]

        for sub in (https_groups, http_groups):
            rng.shuffle(sub)
            target_test_n = max(1, round(sum(len(rs) for _, rs in sub) * test_frac)) if sub else 0
            acc_test = 0
            for _d, rs in sub:
                if acc_test < target_test_n and len(sub) > 1:
                    test_out.extend(rs)
                    acc_test += len(rs)
                else:
                    train_out.extend(rs)

    train_domains = {r["etld1"] for r in train_out}
    test_domains = {r["etld1"] for r in test_out}
    assert len(train_domains & test_domains) == 0, "Domain leakage detected between train and fresh holdout!"

    train_urls = {r["url"] for r in train_out}
    test_urls = {r["url"] for r in test_out}
    assert len(train_urls & test_urls) == 0, "Exact URL leakage detected between train and fresh holdout!"

    train_out = stratified_group_kfold_assign(train_out, n_splits=5, seed=seed)
    return train_out, test_out


def class_summary(recs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    pos = [r for r in recs if r["label"] == 1]
    neg = [r for r in recs if r["label"] == 0]
    pos_https = sum(1 for r in pos if r["scheme"] == "https")
    neg_https = sum(1 for r in neg if r["scheme"] == "https")
    tld_counts_pos = Counter(r["etld1"].split(".")[-1] for r in pos if "." in r["etld1"]).most_common(10)
    tld_counts_neg = Counter(r["etld1"].split(".")[-1] for r in neg if "." in r["etld1"]).most_common(10)
    return {
        "totalSamples": len(recs),
        "phishingCount": len(pos),
        "benignCount": len(neg),
        "uniqueEtld1Count": len({r["etld1"] for r in recs}),
        "phishingUniqueEtld1Count": len({r["etld1"] for r in pos}),
        "benignUniqueEtld1Count": len({r["etld1"] for r in neg}),
        "phishingHttpsPct": round((pos_https / len(pos) * 100) if pos else 0.0, 2),
        "benignHttpsPct": round((neg_https / len(neg) * 100) if neg else 0.0, 2),
        "topPhishingTlds": [{"tld": k, "count": v} for k, v in tld_counts_pos],
        "topBenignTlds": [{"tld": k, "count": v} for k, v in tld_counts_neg],
    }


def build_benchmark_dataset(
    target_size: int = 2400,
    test_frac: float = 0.25,
    seed: int = 42,
    fetch_public: bool = False,
    phish_csv: Optional[Path] = None,
    benign_csv: Optional[Path] = None,
    dataset_out: Path = DEFAULT_DATASET_OUT,
    manifest_out: Path = DEFAULT_MANIFEST_OUT,
    external_out: Path = DEFAULT_EXTERNAL_OUT,
) -> Dict[str, Any]:
    matcher = refresh_psl_if_requested(fetch_public=fetch_public)
    raw_cache_dir = ML_DIR / "data" / "raw_cache"
    seen_urls, seen_domains = load_seen_exclusions(SEEN_V2_FILE)

    phish_raw: List[Dict[str, str]] = []
    benign_raw: List[Tuple[int, str, str]] = []
    sources_meta: List[Dict[str, Any]] = []

    if phish_csv and phish_csv.exists():
        loaded = load_urls_from_csv_or_txt(phish_csv)
        phish_raw = [{"url": u, "source": phish_csv.name} for u in loaded]
        sources_meta.append({
            "name": f"Local CSV ({phish_csv.name})",
            "snapshotDate": dt.datetime.fromtimestamp(phish_csv.stat().st_mtime, tz=dt.timezone.utc).isoformat(),
            "license": "User-supplied dataset",
            "role": "train_and_fresh_holdout_phishing",
            "rawCount": len(loaded),
        })

    if benign_csv and benign_csv.exists():
        loaded_b = load_urls_from_csv_or_txt(benign_csv)
        benign_raw = [(i + 1, u, benign_csv.name) for i, u in enumerate(loaded_b)]
        sources_meta.append({
            "name": f"Local CSV ({benign_csv.name})",
            "snapshotDate": dt.datetime.fromtimestamp(benign_csv.stat().st_mtime, tz=dt.timezone.utc).isoformat(),
            "license": "User-supplied dataset",
            "role": "train_and_fresh_holdout_benign",
            "rawCount": len(loaded_b),
        })

    if not phish_raw or not benign_raw:
        fp, bd, meta_list = load_train_holdout_feeds(raw_cache_dir)
        if not phish_raw:
            phish_raw = fp
        if not benign_raw:
            benign_raw = bd
        sources_meta.extend(meta_list)

    phish_clean, benign_clean, conflict_audit = clean_and_resolve_conflicts(phish_raw, benign_raw, matcher)

    rng = random.Random(seed)
    half_target = max(100, target_size // 2)

    # Filter out previously seen v2 test URLs & eTLD+1 domains + cap max 2 phishing URLs per eTLD+1
    rng.shuffle(phish_clean)
    phish_by_domain_count: Counter[str] = Counter()
    selected_phish: List[Dict[str, Any]] = []
    excluded_seen_hits = 0

    for item in phish_clean:
        canon = item["url"]
        etld1 = item["etld1"]
        if canon in seen_urls or etld1 in seen_domains:
            excluded_seen_hits += 1
            continue
        if phish_by_domain_count[etld1] >= 2:
            continue
        phish_by_domain_count[etld1] += 1
        selected_phish.append({
            "url": canon,
            "label": 1,
            "etld1": etld1,
            "scheme": item["scheme"],
            "source": item.get("source", "PhishTank"),
            "bucket": "phishing_verified_feed",
        })
        if len(selected_phish) >= half_target:
            break

    all_phish_domains: Set[str] = {r["etld1"] for r in phish_clean} | seen_domains | URL_SHORTENERS

    # Build benign split strictly disjoint from all phishing domains and seen v2 test domains
    rng.shuffle(benign_clean)
    selected_benign: List[Dict[str, Any]] = []
    benign_etld_used: Set[str] = set()
    benign_seen_urls: Set[str] = set()
    benign_target = len(selected_phish)
    hard_target = int(benign_target * 0.15)
    made_hard = 0
    tmpl_idx = 0

    for _rank, raw_host, etld1 in benign_clean:
        if len(selected_benign) >= benign_target:
            break
        if etld1 in all_phish_domains or etld1 in benign_etld_used:
            continue

        if "://" in raw_host:
            raw_url = raw_host
            bucket = "benign_csv"
        elif made_hard < hard_target:
            tmpl = BENIGN_HARD_TEMPLATES[tmpl_idx % len(BENIGN_HARD_TEMPLATES)]
            raw_url = tmpl.format(d=raw_host)
            bucket = "benign_hard_negative_tranco"
            made_hard += 1
        else:
            base_host = raw_host[4:] if raw_host.startswith("www.") else raw_host
            tmpl = BENIGN_STANDARD_TEMPLATES[tmpl_idx % len(BENIGN_STANDARD_TEMPLATES)]
            raw_url = tmpl.format(d=base_host)
            bucket = "benign_tranco_nav"

        canon, scheme, check_etld = canonicalize_url(raw_url)
        if not canon or canon in seen_urls or canon in benign_seen_urls or check_etld in all_phish_domains or check_etld in benign_etld_used:
            continue
        benign_seen_urls.add(canon)
        benign_etld_used.add(check_etld)
        selected_benign.append({
            "url": canon,
            "label": 0,
            "etld1": check_etld,
            "scheme": scheme,
            "source": "Tranco Top-1M",
            "bucket": bucket,
        })
        tmpl_idx += 1

    combined = selected_phish + selected_benign
    train_records, fresh_holdout_records = split_domain_disjoint_train_test(combined, test_frac=test_frac, seed=seed)

    train_urls = {r["url"] for r in train_records}
    holdout_urls = {r["url"] for r in fresh_holdout_records}
    train_domains = {r["etld1"] for r in train_records}
    holdout_domains = {r["etld1"] for r in fresh_holdout_records}

    exact_url_overlap = len(train_urls & holdout_urls)
    domain_overlap = len(train_domains & holdout_domains)
    seen_test_url_overlap = len((train_urls | holdout_urls) & seen_urls)
    seen_test_domain_overlap = len((train_domains | holdout_domains) & seen_domains)

    assert exact_url_overlap == 0, "Exact URL leakage between train and fresh holdout"
    assert domain_overlap == 0, "eTLD+1 leakage between train and fresh holdout"
    assert seen_test_url_overlap == 0, "Seen v2 test URL leaked into fresh dataset"
    assert seen_test_domain_overlap == 0, "Seen v2 test eTLD+1 leaked into fresh dataset"

    # Build External Newer-Source Evaluation Set (zero overlap with train, fresh holdout, or seen v2 test)
    ext_phish_raw, ext_benign_raw, ext_sources_meta = load_external_feeds(raw_cache_dir)
    ext_phish_clean, ext_benign_clean, ext_conflict_audit = clean_and_resolve_conflicts(ext_phish_raw, ext_benign_raw, matcher)

    internal_urls_all = train_urls | holdout_urls | seen_urls
    internal_domains_all = train_domains | holdout_domains | seen_domains

    rng_ext = random.Random(seed + 101)
    rng_ext.shuffle(ext_phish_clean)
    ext_phish_selected: List[Dict[str, Any]] = []
    ext_phish_dom_cnt: Counter[str] = Counter()

    for item in ext_phish_clean:
        canon = item["url"]
        etld1 = item["etld1"]
        if canon in internal_urls_all or etld1 in internal_domains_all:
            continue
        if ext_phish_dom_cnt[etld1] >= 2:
            continue
        ext_phish_dom_cnt[etld1] += 1
        ext_phish_selected.append({
            "url": canon,
            "label": 1,
            "etld1": etld1,
            "scheme": item["scheme"],
            "source": item.get("source", "ExternalFeed"),
            "bucket": "external_newer_phishing",
        })

    ext_all_phish_domains = internal_domains_all | {r["etld1"] for r in ext_phish_clean} | URL_SHORTENERS
    rng_ext.shuffle(ext_benign_clean)
    ext_benign_selected: List[Dict[str, Any]] = []
    ext_benign_dom_used: Set[str] = set()
    ext_benign_urls_seen: Set[str] = set()
    ext_idx = 0

    for _rank, raw_host, etld1 in ext_benign_clean:
        if len(ext_benign_selected) >= len(ext_phish_selected):
            break
        if etld1 in ext_all_phish_domains or etld1 in ext_benign_dom_used:
            continue
        tmpl = EXTERNAL_BENIGN_TEMPLATES[ext_idx % len(EXTERNAL_BENIGN_TEMPLATES)]
        base_host = raw_host[4:] if raw_host.startswith("www.") else raw_host
        raw_url = tmpl.format(d=base_host)
        canon, scheme, check_etld = canonicalize_url(raw_url)
        if not canon or canon in internal_urls_all or canon in ext_benign_urls_seen or check_etld in ext_all_phish_domains or check_etld in ext_benign_dom_used:
            continue
        ext_benign_urls_seen.add(canon)
        ext_benign_dom_used.add(check_etld)
        ext_benign_selected.append({
            "url": canon,
            "label": 0,
            "etld1": check_etld,
            "scheme": scheme,
            "source": "Majestic Million",
            "bucket": "external_majestic_benign",
        })
        ext_idx += 1

    external_records = ext_phish_selected + ext_benign_selected
    ext_urls = {r["url"] for r in external_records}
    ext_domains = {r["etld1"] for r in external_records}
    assert len(ext_urls & internal_urls_all) == 0, "External test overlaps internal/seen URLs"
    assert len(ext_domains & internal_domains_all) == 0, "External test overlaps internal/seen eTLD+1 domains"

    train_sld = {d.split(".")[0] for d in train_domains if "." in d}
    holdout_sld = {d.split(".")[0] for d in holdout_domains if "." in d}
    near_dup_labels = sorted(list((train_sld & holdout_sld) - {"www", "mail", "app"}))[:20]

    benchmark_type = "PUBLIC_BENCHMARK" if len(combined) >= 1000 and len(fresh_holdout_records) >= 250 else "LEGACY_SMALL_CORPUS"
    train_sha = sha256_text("\n".join(f"{r['label']}:{r['url']}" for r in train_records))
    test_sha = sha256_text("\n".join(f"{r['label']}:{r['url']}" for r in fresh_holdout_records))
    ext_sha = sha256_text("\n".join(f"{r['label']}:{r['url']}" for r in external_records))

    manifest = {
        "schemaVersion": "cybershield_benchmark_v3",
        "benchmarkType": benchmark_type,
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "seed": seed,
        "sources": sources_meta,
        "externalSources": ext_sources_meta,
        "totalSamples": len(combined),
        "uniqueEtld1Count": len({r["etld1"] for r in combined}),
        "deduplicationAndConflicts": {
            **conflict_audit,
            "externalConflicts": ext_conflict_audit,
        },
        "seenTestExclusion": {
            "seenBenchmarkFile": str(SEEN_V2_FILE.relative_to(ROOT_DIR)) if SEEN_V2_FILE.exists() else None,
            "seenUrlsQuarantined": len(seen_urls),
            "seenDomainsQuarantined": len(seen_domains),
            "excludedRawHits": excluded_seen_hits,
            "overlapWithTrainOrHoldout": seen_test_url_overlap + seen_test_domain_overlap,
        },
        "train": {
            **class_summary(train_records),
            "sha256": train_sha,
            "cvFolds": 5,
        },
        "test": {
            **class_summary(fresh_holdout_records),
            "sha256": test_sha,
        },
        "externalTest": {
            **class_summary(external_records),
            "sha256": ext_sha,
            "overlapWithInternalDomains": len(ext_domains & (train_domains | holdout_domains)),
            "overlapWithSeenTestDomains": len(ext_domains & seen_domains),
        },
        "leakageAudit": {
            "exactUrlOverlap": exact_url_overlap,
            "etld1DomainOverlap": domain_overlap,
            "seenTestOverlap": seen_test_url_overlap + seen_test_domain_overlap,
            "externalOverlap": len(ext_domains & internal_domains_all),
            "disjointVerified": exact_url_overlap == 0 and domain_overlap == 0 and seen_test_domain_overlap == 0 and len(ext_domains & internal_domains_all) == 0,
            "nearDuplicateSldCount": len(near_dup_labels),
            "nearDuplicateSldSamples": near_dup_labels[:10],
        },
    }

    dataset_payload = {
        "schemaVersion": "cybershield_benchmark_v3",
        "benchmarkType": benchmark_type,
        "generatedAt": manifest["generatedAt"],
        "manifest": manifest,
        "train": train_records,
        "test": fresh_holdout_records,
    }

    external_payload = {
        "schemaVersion": "cybershield_external_test_v1",
        "generatedAt": manifest["generatedAt"],
        "seed": seed + 101,
        "sources": ext_sources_meta,
        "summary": manifest["externalTest"],
        "records": external_records,
    }

    dataset_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    external_out.parent.mkdir(parents=True, exist_ok=True)

    dataset_out.write_text(json.dumps(dataset_payload, indent=2), encoding="utf-8")
    manifest_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    external_out.write_text(json.dumps(external_payload, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build domain-disjoint CyberShield benchmark & external datasets.")
    parser.add_argument("--fetch-public", action="store_true", help="Refresh Mozilla PSL from public URL.")
    parser.add_argument("--phish-csv", type=Path, default=None, help="Optional local CSV/txt path of phishing URLs.")
    parser.add_argument("--benign-csv", type=Path, default=None, help="Optional local CSV/txt path of benign domains/URLs.")
    parser.add_argument("--target-size", type=int, default=2400, help="Target train + fresh holdout size (50/50 balanced).")
    parser.add_argument("--test-domain-frac", type=float, default=0.25, help="Fraction of eTLD+1 groups reserved for fresh holdout.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-dir", type=Path, default=ML_DIR / "artifacts")
    args = parser.parse_args()

    manifest = build_benchmark_dataset(
        target_size=args.target_size,
        test_frac=args.test_domain_frac,
        seed=args.seed,
        fetch_public=args.fetch_public,
        phish_csv=args.phish_csv,
        benign_csv=args.benign_csv,
        dataset_out=args.output_dir / "benchmark_dataset.json",
        manifest_out=args.output_dir / "dataset_manifest.json",
        external_out=args.output_dir / "external_test_dataset.json",
    )
    print(json.dumps({
        "schemaVersion": manifest["schemaVersion"],
        "trainSamples": manifest["train"]["totalSamples"],
        "freshHoldoutSamples": manifest["test"]["totalSamples"],
        "externalSamples": manifest["externalTest"]["totalSamples"],
        "conflictsRemoved": manifest["deduplicationAndConflicts"],
        "leakageAudit": manifest["leakageAudit"],
    }, indent=2))


if __name__ == "__main__":
    main()
