"""
Mozilla Public Suffix List (eTLD+1) Extractor — zero external dependencies.
Supports wildcard rules (*.compute.amazonaws.com), exception rules (!city.kawasaki.jp),
multi-part ccTLDs (.co.uk, .co.in, .gov.in, .com.au, etc.), IPv4 addresses, and Punycode.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Optional, Set, Tuple
from urllib.parse import urlparse

DEFAULT_PSL_PATH = Path(__file__).resolve().parent / "data" / "psl_rules.txt"

# Fallback curated multi-label public suffixes if external psl_rules.txt is not present
BUILTIN_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in", "ac.in", "edu.in", "res.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "co.kr", "ne.kr", "or.kr", "re.kr", "go.kr", "ac.kr",
    "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
    "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk",
    "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "bel.tr",
    "com.ar", "org.ar", "gob.ar", "edu.ar", "net.ar",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.my", "net.my", "org.my", "gov.my", "edu.my",
    "co.th", "in.th", "ac.th", "go.th", "or.th",
    "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
    "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
    "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
    "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
    "com.es", "nom.es", "org.es", "gob.es", "edu.es",
    "co.il", "org.il", "net.il", "ac.il", "gov.il",
    "eu.cc", "com.ru", "net.ru", "org.ru", "pp.ru",
    # Common cloud / hosting public suffixes where tenant subdomains are independent sites
    "pages.dev", "workers.dev", "blogspot.com", "github.io", "gitlab.io",
    "herokuapp.com", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "pythonanywhere.com",
    "weebly.com", "wixsite.com", "duckdns.org", "ddns.net", "trycloudflare.com",
    "ngrok-free.app", "r2.dev", "glitch.me", "replit.app", "fly.dev",
}


class PublicSuffixMatcher:
    def __init__(self, psl_path: Optional[Path] = None) -> None:
        self.exact: Set[str] = set(BUILTIN_MULTI_SUFFIXES)
        self.wildcards: Set[str] = set()
        self.exceptions: Set[str] = set()

        target = psl_path or DEFAULT_PSL_PATH
        if target.exists():
            self._load_psl_file(target)

    def _load_psl_file(self, path: Path) -> None:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("//"):
                    continue
                rule = line.split()[0].lower()
                try:
                    rule_ascii = rule.encode("idna").decode("ascii")
                except Exception:
                    rule_ascii = rule
                if rule_ascii.startswith("!"):
                    self.exceptions.add(rule_ascii[1:])
                elif rule_ascii.startswith("*."):
                    self.wildcards.add(rule_ascii[2:])
                else:
                    self.exact.add(rule_ascii)

    def extract_host(self, url: str) -> str:
        clean = (url or "").strip()
        if not clean:
            return ""
        candidate = clean if "://" in clean else f"http://{clean}"
        parsed = urlparse(candidate)
        netloc = parsed.netloc or ""
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[-1]
        if netloc.startswith("[") and "]" in netloc:
            host = netloc[1:netloc.index("]")]
        else:
            host = netloc.split(":")[0]
        host = host.strip().rstrip(".").lower()
        if not host:
            return ""
        try:
            host = host.encode("idna").decode("ascii")
        except Exception:
            pass
        return host

    def extract_etld_plus_one(self, url_or_host: str) -> str:
        host = self.extract_host(url_or_host) if ("://" in url_or_host or "/" in url_or_host or "?" in url_or_host or ":" in url_or_host or "@" in url_or_host) else url_or_host.strip().rstrip(".").lower()
        if not host:
            return ""
        # Check IPv4 / IPv6
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass

        labels = [lbl for lbl in host.split(".") if lbl]
        if len(labels) <= 1:
            return host

        # 1. Check exception rules (!label.suffix -> public suffix is suffix without first label)
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exceptions:
                # suffix is labels[i+1:], so eTLD+1 is labels[i:]
                return cand

        # 2. Find longest matching wildcard or exact rule
        best_suffix_len = 1  # fallback: last single TLD label
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exact:
                best_suffix_len = max(best_suffix_len, len(labels) - i)
            if i + 1 < len(labels):
                parent = ".".join(labels[i + 1:])
                if parent in self.wildcards:
                    best_suffix_len = max(best_suffix_len, len(labels) - i)

        if len(labels) <= best_suffix_len:
            return host
        return ".".join(labels[-(best_suffix_len + 1):])


_DEFAULT_MATCHER: Optional[PublicSuffixMatcher] = None


def get_psl_matcher() -> PublicSuffixMatcher:
    global _DEFAULT_MATCHER
    if _DEFAULT_MATCHER is None:
        _DEFAULT_MATCHER = PublicSuffixMatcher()
    return _DEFAULT_MATCHER


def extract_etld1(url: str) -> str:
    return get_psl_matcher().extract_etld_plus_one(url)


def canonicalize_url(raw_url: str) -> Tuple[str, str, str]:
    """
    Returns (canonical_url, scheme, etld1).
    Lowercases scheme and host, trims whitespace, normalizes empty path/trailing slash consistently
    while preserving non-root paths, query strings, and port honestly.
    """
    clean = (raw_url or "").strip()
    if not clean:
        return "", "http", ""
    candidate = clean if "://" in clean else f"http://{clean}"
    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        scheme = "http"

    netloc = parsed.netloc
    userinfo = ""
    host_port = netloc
    if "@" in netloc:
        userinfo, host_port = netloc.rsplit("@", 1)
        userinfo = f"{userinfo}@"

    host = host_port
    port = ""
    if host_port.startswith("[") and "]" in host_port:
        end_bracket = host_port.index("]")
        host = host_port[: end_bracket + 1].lower()
        rest = host_port[end_bracket + 1 :]
        if rest.startswith(":"):
            port = rest
    elif ":" in host_port:
        h, p = host_port.rsplit(":", 1)
        host = h.lower()
        if p and not ((scheme == "http" and p == "80") or (scheme == "https" and p == "443")):
            port = f":{p}"
    else:
        host = host_port.lower()

    host = host.rstrip(".")
    path = parsed.path or ""
    if path == "/":
        path = ""
    elif len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    query = f"?{parsed.query}" if parsed.query else ""
    canon = f"{scheme}://{userinfo}{host}{port}{path}{query}"
    etld1 = extract_etld1(canon)
    return canon, scheme, etld1
