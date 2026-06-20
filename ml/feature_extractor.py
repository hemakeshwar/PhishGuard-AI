import re
import math
from collections import Counter
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Suspicious Keyword & TLD Lists
# ---------------------------------------------------------------------------

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "bank", "wallet",
    "signin", "password", "update", "confirm", "paypal", "amazon",
    "microsoft", "google", "ebay", "apple", "netflix", "support",
    "billing", "auth", "credential", "reset", "recovery", "urgent"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".ru",
    ".top", ".click", ".link", ".work", ".party", ".download",
    ".zip", ".review", ".country", ".kim", ".science", ".bid"
]


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------

def calculate_entropy(text):
    """
    Shannon entropy using Counter — O(n), safe for large datasets.
    High entropy = random-looking URL = common in auto-generated phishing links.
    """
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return round(
        -sum((c / length) * math.log2(c / length) for c in counts.values()),
        4
    )


# ---------------------------------------------------------------------------
# IP Detection
# ---------------------------------------------------------------------------

def contains_ip(url):
    """
    Detects raw IP address in URL.
    Anchored with word boundaries to avoid false positives on
    version numbers, dates, or digit-heavy domain segments.
    """
    ip_pattern = r"(?<![.\d])(\d{1,3}\.){3}\d{1,3}(?![.\d])"
    return int(bool(re.search(ip_pattern, url)))


# ---------------------------------------------------------------------------
# Keyword & TLD Checks
# ---------------------------------------------------------------------------

def count_suspicious_keywords(url):
    """
    Counts how many suspicious keywords appear in the URL (case-insensitive).
    """
    url_lower = url.lower()
    return sum(keyword in url_lower for keyword in SUSPICIOUS_KEYWORDS)


def has_suspicious_tld(domain):
    """
    Returns 1 if domain ends with a known suspicious TLD.
    """
    domain_lower = domain.lower()
    return int(any(domain_lower.endswith(tld) for tld in SUSPICIOUS_TLDS))


# ---------------------------------------------------------------------------
# Subdomain Count
# ---------------------------------------------------------------------------

def count_subdomains(domain):
    """
    Counts real subdomains, ignoring 'www' (not a meaningful subdomain)
    and handling ccTLDs like .co.uk correctly.

    Examples:
        google.com          → 0
        www.google.com      → 0  (www stripped)
        mail.google.com     → 1
        a.b.google.com      → 2
        google.co.uk        → 0  (co.uk = 2-part TLD)
    """
    domain = domain.lower()

    # Strip www prefix — not a real subdomain
    if domain.startswith("www."):
        domain = domain[4:]

    parts = domain.split(".")

    # Known 2-part TLDs (ccTLDs): co.uk, com.au, co.in, etc.
    TWO_PART_TLDS = {
        "co.uk", "co.in", "co.jp", "co.nz", "co.za",
        "com.au", "com.br", "com.cn", "net.au", "org.uk"
    }

    if len(parts) >= 2:
        possible_tld = ".".join(parts[-2:])
        if possible_tld in TWO_PART_TLDS:
            # domain = sub.sub.brand.co.uk → parts[-3] is brand
            return max(0, len(parts) - 3)

    # Standard case: brand.tld → 2 parts, no subdomains
    return max(0, len(parts) - 2)


# ---------------------------------------------------------------------------
# URL Normalization
# ---------------------------------------------------------------------------

def normalize_url(url):
    """
    Ensures URL has a scheme so urlparse works correctly.
    Strips whitespace. Raises ValueError for non-string input.
    """
    if not url or not isinstance(url, str):
        raise ValueError(f"Invalid URL: expected non-empty string, got {type(url)}")

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


# ---------------------------------------------------------------------------
# Main Feature Extractor
# ---------------------------------------------------------------------------

# Canonical feature order — must match predictor.py FEATURE_ORDER exactly.
# Never change the order here without retraining the model.
FEATURE_ORDER = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "question_mark_count",
    "equal_count",
    "ampersand_count",
    "at_count",
    "digit_count",
    "subdomain_count",
    "https",
    "contains_ip",
    "has_at_symbol",
    "suspicious_keyword_count",
    "suspicious_tld",
    "entropy",
]


def extract_features(url):
    """
    Extracts a fixed-length numerical feature vector from a URL.
    Returns a dict with keys matching FEATURE_ORDER.
    """
    url = normalize_url(url)
    parsed = urlparse(url)

    domain = parsed.netloc
    path   = parsed.path
    query  = parsed.query

    features = {

        # --- Length Features ---
        "url_length":    len(url),
        "domain_length": len(domain),
        "path_length":   len(path),
        "query_length":  len(query),

        # --- Character Counts ---
        "dot_count":            url.count("."),
        "hyphen_count":         url.count("-"),
        "underscore_count":     url.count("_"),
        "slash_count":          url.count("/"),
        "question_mark_count":  url.count("?"),
        "equal_count":          url.count("="),
        "ampersand_count":      url.count("&"),
        "at_count":             url.count("@"),

        # --- Digit Count ---
        "digit_count": sum(c.isdigit() for c in url),

        # --- Domain Structure ---
        "subdomain_count": count_subdomains(domain),

        # --- Security Indicators ---
        "https":         int(parsed.scheme == "https"),
        "contains_ip":   contains_ip(url),
        "has_at_symbol": int("@" in url),   # e.g. http://google.com@evil.com

        # --- Suspicious Indicators ---
        "suspicious_keyword_count": count_suspicious_keywords(url),
        "suspicious_tld":           has_suspicious_tld(domain),

        # --- Entropy ---
        "entropy": calculate_entropy(url),
    }

    # Validate all expected features are present
    missing = [f for f in FEATURE_ORDER if f not in features]
    if missing:
        raise KeyError(f"Missing features during extraction: {missing}")

    return features


# ---------------------------------------------------------------------------
# Quick Test
# ---------------------------------------------------------------------------

if __name__ == "__main__":

    test_urls = [
        "https://secure-login-bank.xyz/account/verify?id=123",
        "http://192.168.1.1/admin/login",
        "https://www.google.com",
        "http://google.com@evil.com/steal",
        "http://mail.accounts.paypal.secure-login.tk/verify?user=1&token=abc",
    ]

    for url in test_urls:
        print(f"\n{'='*60}")
        print(f"URL: {url}")
        result = extract_features(url)
        for key, value in result.items():
            print(f"  {key:<28}: {value}")