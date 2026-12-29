"""
Drop-in FastAPI integration helper & standalone endpoint patch for `email_analyzer.py` (Render deployment).

Reuses CyberShield's canonical offline lexical URL feature extractor (`python/features.py`) and
CV-selected model artifact (`ml/artifacts/phishing_rf_model.json`) to enrich `.eml` analysis with:
  - `phishing_probability` (0-100 max URL probability across extracted URLs, or None if no URLs)
  - `url_flags` (canonical risk flags across extracted URLs)
  - `warnings` (analyst warnings for shorteners, '@' authority tricks, IDN, low-confidence margins)
  - `url_analyses` (per-URL breakdown keeping existing `extracted_urls` and all rule fields intact)

Safety guarantee: Never resolves, fetches, or visits any URL extracted from email bodies.
"""

from __future__ import annotations

import email
import hashlib
import json
import math
import re
import sys
from email import policy
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

ML_DIR = Path(__file__).resolve().parent
ROOT_DIR = ML_DIR.parent
PYTHON_DIR = ROOT_DIR / "python"
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

from features import extract_url_features, extract_url_flags_and_warnings  # noqa: E402

DEFAULT_MODEL_PATH = ML_DIR / "artifacts" / "phishing_rf_model.json"
URL_REGEX = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
ANCHOR_HREF_REGEX = re.compile(r'href=["\'](https?://[^"\'\s>]+)["\']', re.IGNORECASE)


def _predict_tree(node: Dict[str, Any], vec: List[float], leaf_key: str = "prob") -> float:
    curr = node
    while not curr.get("leaf"):
        f_idx = int(curr.get("featureIdx", 0))
        thr = float(curr.get("threshold", 0.0))
        curr = curr["left"] if vec[f_idx] <= thr else curr["right"]
    if leaf_key in curr:
        return float(curr[leaf_key])
    return float(curr.get("prob", curr.get("val", 0.0)))


class UrlPhishingClassifier:
    """Offline URL phishing classifier loaded once from phishing_rf_model.json."""

    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self.loaded = False
        self.model: Dict[str, Any] = {}
        self.feature_names: List[str] = []
        self.threshold: float = 0.50
        self.version: str = "unavailable"
        self.algorithm: str = "RandomForestClassifier"
        self._load()

    def _load(self) -> None:
        if not self.model_path.exists():
            self.loaded = False
            return
        data = json.loads(self.model_path.read_text(encoding="utf-8"))
        trees = data.get("trees") or []
        feature_names = data.get("featureNames") or []
        if not trees or not feature_names:
            self.loaded = False
            return
        self.model = data
        self.feature_names = list(feature_names)
        self.threshold = float(data.get("selectedThreshold", 0.50))
        self.version = str(data.get("version", "unknown"))
        self.algorithm = str(data.get("algorithm", "RandomForestClassifier"))
        self.loaded = True

    def score_url(self, url: str) -> Dict[str, Any]:
        if not self.loaded:
            diag = extract_url_flags_and_warnings(url, phishing_probability=0.0, threshold=0.50)
            return {
                "url": url,
                "phishing_probability": None,
                "phishing_probability_pct": None,
                "is_phishing": None,
                "model_version": self.version,
                "threshold": self.threshold,
                "url_flags": [f for f in diag["url_flags"] if f != "LOW_CONFIDENCE_MARGIN"],
                "warnings": diag["warnings"] + ["URL ML model artifact unavailable; rule-only flags reported."],
            }

        feats = extract_url_features(url)
        vec = [float(feats[name]) for name in self.feature_names]
        trees = self.model["trees"]

        if self.algorithm == "GradientBoostedTrees":
            lr = float(self.model.get("learningRate", 0.12))
            raw = float(self.model.get("initScore", 0.0)) + lr * sum(_predict_tree(t, vec, "val") for t in trees)
            raw = max(-30.0, min(30.0, raw))
            prob = 1.0 / (1.0 + math.exp(-raw))
        else:
            prob = sum(_predict_tree(t, vec, "prob") for t in trees) / max(1, len(trees))

        diag = extract_url_flags_and_warnings(url, phishing_probability=prob, threshold=self.threshold)
        return {
            "url": url,
            "phishing_probability": round(prob, 4),
            "phishing_probability_pct": int(round(prob * 100)),
            "is_phishing": bool(prob >= self.threshold),
            "model_version": self.version,
            "threshold": self.threshold,
            "url_flags": diag["url_flags"],
            "warnings": diag["warnings"],
        }


@lru_cache(maxsize=1)
def get_classifier(model_path: str = str(DEFAULT_MODEL_PATH)) -> UrlPhishingClassifier:
    return UrlPhishingClassifier(Path(model_path))


def enrich_extracted_urls(
    urls: List[str],
    model_path: Path = DEFAULT_MODEL_PATH,
) -> Dict[str, Any]:
    """
    Runs the unified CyberShield URL classifier offline across extracted email URLs.
    Safe when `urls` is empty or the model file is unavailable.
    """
    clf = get_classifier(str(model_path))
    seen = set()
    url_analyses: List[Dict[str, Any]] = []
    agg_flags: List[str] = []
    agg_warnings: List[str] = []
    flag_seen = set()
    warn_seen = set()
    max_pct: Optional[int] = None

    for raw in urls:
        clean = str(raw or "").strip().rstrip(".,;:!?")
        if not clean or clean in seen:
            continue
        seen.add(clean)
        res = clf.score_url(clean)
        url_analyses.append(res)
        pct = res.get("phishing_probability_pct")
        if isinstance(pct, (int, float)):
            max_pct = int(pct) if max_pct is None else max(max_pct, int(pct))
        for flag in res.get("url_flags", []):
            if flag not in flag_seen:
                flag_seen.add(flag)
                agg_flags.append(flag)
        for warn in res.get("warnings", []):
            if warn not in warn_seen:
                warn_seen.add(warn)
                agg_warnings.append(warn)

    return {
        "phishingProbability": max_pct,
        "url_flags": agg_flags,
        "warnings": agg_warnings,
        "url_analyses": url_analyses,
    }


def analyze_eml_bytes_with_url_ml(
    raw_bytes: bytes,
    model_path: Path = DEFAULT_MODEL_PATH,
) -> Dict[str, Any]:
    """
    Standalone offline `.eml` parser + rule checks + URL ML classifier enrichment.
    Compatible with CyberShield Render Email API response schema while preserving rule outputs.
    """
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    subject = str(msg.get("Subject") or "(No Subject)")
    from_raw = str(msg.get("From") or "")
    reply_to = str(msg.get("Reply-To") or "")
    return_path = str(msg.get("Return-Path") or "")

    from_name, from_addr = email.utils.parseaddr(from_raw)
    sender_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    _, reply_addr = email.utils.parseaddr(reply_to)
    reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
    reply_to_mismatch = bool(reply_domain and sender_domain and reply_domain != sender_domain)

    body_chunks: List[str] = []
    attachments: List[Dict[str, Any]] = []
    for part in msg.walk():
        disp = str(part.get_content_disposition() or "")
        fname = part.get_filename()
        if fname or disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": fname or "attachment",
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "content_type": part.get_content_type(),
            })
            continue
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                body_chunks.append(part.get_content())
            except Exception:
                raw_part = part.get_payload(decode=True) or b""
                body_chunks.append(raw_part.decode("utf-8", errors="ignore"))

    joined_body = "\n".join(body_chunks)
    extracted_urls: List[str] = []
    for match in ANCHOR_HREF_REGEX.findall(joined_body) + URL_REGEX.findall(joined_body):
        u = match.strip().rstrip(".,;:!?")
        if u and u not in extracted_urls:
            extracted_urls.append(u)
            if len(extracted_urls) >= 25:
                break

    ml_summary = enrich_extracted_urls(extracted_urls, model_path=model_path)

    auth_raw = " ".join(msg.get_all("Authentication-Results") or []).lower()
    spf = "FAIL" if "spf=fail" in auth_raw else ("PASS" if "spf=pass" in auth_raw else "NONE")
    dkim = "FAIL" if "dkim=fail" in auth_raw else ("PASS" if "dkim=pass" in auth_raw else "NONE")
    dmarc = "FAIL" if "dmarc=fail" in auth_raw else ("PASS" if "dmarc=pass" in auth_raw else "NONE")

    spoofing_flags: List[str] = []
    if reply_to_mismatch:
        spoofing_flags.append(f"Reply-To domain '{reply_domain}' differs from sender domain '{sender_domain}'.")

    risk_score = 10
    if spf == "FAIL":
        risk_score += 22
    if dkim == "FAIL":
        risk_score += 20
    if dmarc == "FAIL":
        risk_score += 25
    if reply_to_mismatch:
        risk_score += 18
    if isinstance(ml_summary["phishingProbability"], int) and ml_summary["phishingProbability"] >= 50:
        risk_score = max(risk_score, min(100, int(round(0.4 * risk_score + 0.6 * ml_summary["phishingProbability"]))))
    risk_score = min(100, max(2, risk_score))
    verdict = "PHISHING" if risk_score >= 65 else ("SUSPICIOUS" if risk_score >= 35 else "SAFE")

    return {
        "verdict": verdict,
        "risk_score": risk_score,
        "subject": subject,
        "from_display_name": from_name,
        "from_email": from_addr,
        "sender_domain": sender_domain,
        "reply_to": reply_to,
        "return_path": return_path,
        "reply_to_mismatch": reply_to_mismatch,
        "spoofing_flags": spoofing_flags,
        "auth": {"SPF": spf, "DKIM": dkim, "DMARC": dmarc},
        "extracted_urls": extracted_urls,
        "attachments": attachments,
        "phishingProbability": ml_summary["phishingProbability"],
        "url_flags": ml_summary["url_flags"],
        "warnings": ml_summary["warnings"],
        "url_analyses": ml_summary["url_analyses"],
    }


def register_fastapi_routes(app: Any) -> None:
    """Attach `/api/analyze-email` patch onto an existing FastAPI instance if FastAPI is installed."""
    from fastapi import File, UploadFile

    @app.post("/api/analyze-email")
    async def analyze_email_endpoint(file: UploadFile = File(...)) -> Dict[str, Any]:
        raw = await file.read()
        return analyze_eml_bytes_with_url_ml(raw)
