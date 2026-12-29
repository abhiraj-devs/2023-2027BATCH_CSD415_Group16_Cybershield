import math
import re
from typing import Any, Dict, List, Set, Tuple

PHISHING_KEYWORDS: Tuple[str, ...] = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "banking",
    "signin",
    "wallet",
    "support",
    "confirm",
    "ebay",
    "paypal",
    "apple",
    "recover",
)

URL_SHORTENERS: Set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
}

RISKY_TLDS: Tuple[str, ...] = (
    ".tk",
    ".cf",
    ".ga",
    ".ml",
    ".gq",
    ".xyz",
    ".top",
    ".icu",
    ".win",
    ".pw",
    ".vip",
    ".click",
    ".sbs",
    ".cfd",
    ".zip",
)


def calculate_entropy(text: str) -> float:
    """Calculates Shannon entropy to detect randomized/obfuscated strings."""
    if not text:
        return 0.0
    entropy = 0.0
    length = len(text)
    for char in set(text):
        p_x = float(text.count(char)) / length
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy


def canonical_parse_url(url: str) -> Dict[str, Any]:
    """
    Canonical offline lexical URL parser matching CyberShield TypeScript `extractUrlFeatures`
    1:1 across edge cases (uppercase schemes, userinfo@host:port, IPv6 brackets, malformed URLs).
    Never performs DNS lookups or network requests.
    """
    clean_url = (url or "").strip()
    normalized = clean_url if "://" in clean_url else f"http://{clean_url}"

    scheme = "http"
    netloc = ""
    url_path = ""
    query = ""

    scheme_idx = normalized.find("://")
    if scheme_idx >= 0:
        scheme = normalized[:scheme_idx].lower()
        rest = normalized[scheme_idx + 3 :]
        frag_idx = rest.find("#")
        if frag_idx >= 0:
            rest = rest[:frag_idx]
        query_idx = rest.find("?")
        if query_idx >= 0:
            query = rest[query_idx + 1 :]
            rest = rest[:query_idx]
        slash_idx = rest.find("/")
        if slash_idx >= 0:
            netloc = rest[:slash_idx]
            url_path = rest[slash_idx:]
        else:
            netloc = rest
            url_path = ""
    else:
        netloc = normalized.split("/")[0] if normalized else ""

    host_port = netloc.rsplit("@", 1)[-1] if "@" in netloc else netloc
    if host_port.startswith("[") and "]" in host_port:
        host_only = host_port[1 : host_port.index("]")].lower()
    else:
        host_only = host_port.split(":")[0].lower().rstrip(".")

    return {
        "clean_url": clean_url,
        "scheme": scheme,
        "netloc": netloc,
        "host_only": host_only,
        "path": url_path,
        "query": query,
    }


def extract_url_features(url: str) -> Dict[str, float]:
    """Extracts 15 lexical and structural features from a raw URL string."""
    parsed = canonical_parse_url(url)
    clean_url = parsed["clean_url"]
    host_only = parsed["host_only"]
    url_path = parsed["path"]
    query = parsed["query"]
    scheme = parsed["scheme"]

    has_ip = 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host_only) else 0

    lower = clean_url.lower()
    keyword_count = sum(1 for kw in PHISHING_KEYWORDS if kw in lower)

    check_shortener_host = host_only[4:] if host_only.startswith("www.") else host_only
    is_shortened = 1 if check_shortener_host in URL_SHORTENERS else 0

    subdomains = [s for s in host_only.split(".") if s] if host_only else []
    num_subdomains = max(0, len(subdomains) - 2)

    return {
        "url_length": len(clean_url),
        "domain_length": len(host_only),
        "path_length": len(url_path),
        "query_length": len(query),
        "num_dots": clean_url.count("."),
        "num_hyphens": clean_url.count("-"),
        "num_at": clean_url.count("@"),
        "num_slash": clean_url.count("/"),
        "num_digits": sum(1 for c in clean_url if c.isdigit()),
        "num_subdomains": num_subdomains,
        "is_https": 1 if scheme == "https" else 0,
        "has_ip_address": has_ip,
        "is_shortened": is_shortened,
        "entropy": calculate_entropy(clean_url),
        "keyword_count": keyword_count,
    }


def extract_url_flags_and_warnings(
    url: str,
    phishing_probability: float,
    threshold: float = 0.50,
) -> Dict[str, Any]:
    """
    Produces canonical URL security flags and analyst warnings offline (never fetches/visits URLs).
    """
    parsed = canonical_parse_url(url)
    host_only = parsed["host_only"]
    feats = extract_url_features(url)

    flags: List[str] = []
    warnings: List[str] = []

    if phishing_probability >= threshold:
        flags.append("MODEL_PHISHING_THRESHOLD_EXCEEDED")
    if feats["has_ip_address"] == 1:
        flags.append("RAW_IP_HOST")
    if feats["is_shortened"] == 1:
        flags.append("URL_SHORTENER")
        warnings.append(
            f"URL shortener ({host_only}) obscures true destination; never auto-resolved."
        )
    if "xn--" in host_only:
        flags.append("PUNYCODE_IDN")
        warnings.append("Punycode/IDN hostname detected — inspect for homoglyph spoofing.")
    if feats["is_https"] == 0:
        flags.append("INSECURE_HTTP")
    if feats["num_at"] > 0:
        flags.append("USERINFO_AT_SIGN")
        warnings.append("URL contains '@' authority/userinfo separator which can disguise host.")
    if feats["num_subdomains"] >= 3:
        flags.append("EXCESSIVE_SUBDOMAINS")
    if feats["keyword_count"] > 0:
        flags.append("CREDENTIAL_KEYWORDS")
    if any(host_only.endswith(tld) for tld in RISKY_TLDS):
        flags.append("RISKY_TLD")

    margin = abs(float(phishing_probability) - float(threshold))
    if margin <= 0.12:
        flags.append("LOW_CONFIDENCE_MARGIN")
        warnings.append(
            f"Low-confidence URL score ({phishing_probability * 100:.1f}% vs {threshold * 100:.0f}% threshold) — manual review advised."
        )

    return {
        "features": feats,
        "host": host_only,
        "url_flags": flags,
        "warnings": warnings,
    }
