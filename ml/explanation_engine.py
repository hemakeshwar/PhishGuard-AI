FEATURE_THRESHOLDS = {
    "url_length": {
        "high": 75,
        "medium": 54,
        "label": "URL Length",
        "high_msg": "Unusually long URL — often used to hide malicious destinations.",
        "medium_msg": "Moderately long URL — slightly above average.",
        "safe_msg": "URL length is within normal range."
    },
    "domain_length": {
        "high": 30,
        "medium": 20,
        "label": "Domain Length",
        "high_msg": "Very long domain name — common in generated phishing domains.",
        "medium_msg": "Domain name is slightly long.",
        "safe_msg": "Domain length looks normal."
    },
    "path_length": {
        "high": 60,
        "medium": 30,
        "label": "Path Length",
        "high_msg": "Deep or complex URL path — may be obfuscating content.",
        "medium_msg": "Path is moderately long.",
        "safe_msg": "Path length is normal."
    },
    "dot_count": {
        "high": 5,
        "medium": 3,
        "label": "Dot Count",
        "high_msg": "Too many dots — indicates excessive subdomains or obfuscation.",
        "medium_msg": "A few extra dots in the URL.",
        "safe_msg": "Dot count is normal."
    },
    "hyphen_count": {
        "high": 4,
        "medium": 2,
        "label": "Hyphen Count",
        "high_msg": "Many hyphens — phishing domains often use hyphens to mimic brands (e.g. secure-login-bank).",
        "medium_msg": "Some hyphens present in the URL.",
        "safe_msg": "Hyphen usage looks fine."
    },
    "subdomain_count": {
        "high": 3,
        "medium": 1,
        "label": "Subdomain Depth",
        "high_msg": "Multiple subdomains — a common tactic to make URLs appear legitimate.",
        "medium_msg": "URL has a subdomain.",
        "safe_msg": "No unusual subdomain nesting."
    },
    "digit_count": {
        "high": 8,
        "medium": 4,
        "label": "Digit Count",
        "high_msg": "High number of digits — may indicate auto-generated or obfuscated URLs.",
        "medium_msg": "Moderate digits in URL.",
        "safe_msg": "Digit usage is normal."
    },
    "suspicious_keyword_count": {
        "high": 2,
        "medium": 1,
        "label": "Suspicious Keywords",
        "high_msg": "Multiple suspicious keywords found (e.g. login, verify, secure, bank).",
        "medium_msg": "One suspicious keyword detected.",
        "safe_msg": "No suspicious keywords found."
    },
    "entropy": {
        "high": 4.5,
        "medium": 3.8,
        "label": "URL Entropy",
        "high_msg": "High randomness in URL characters — typical of auto-generated phishing links.",
        "medium_msg": "Slightly elevated entropy.",
        "safe_msg": "URL entropy is within normal range."
    },
    "slash_count": {
        "high": 6,
        "medium": 4,
        "label": "Slash Count",
        "high_msg": "Deeply nested path — often used to obscure destination.",
        "medium_msg": "Moderate path depth.",
        "safe_msg": "Path depth is normal."
    },
    "query_length": {
        "high": 50,
        "medium": 20,
        "label": "Query String Length",
        "high_msg": "Very long query string — could be hiding payloads or tracking parameters.",
        "medium_msg": "Moderately long query string.",
        "safe_msg": "Query string length is normal."
    },
}


BINARY_FLAGS = {
    "https": {
        "label": "HTTPS",
        "flag_0_msg": "No HTTPS — connection is not encrypted. Phishing sites often skip SSL.",
        "flag_1_msg": "HTTPS is present.",
        "risky_value": 0
    },
    "contains_ip": {
        "label": "IP Address in URL",
        "flag_0_msg": "No IP address in URL.",
        "flag_1_msg": "IP address detected in URL — legitimate sites rarely use raw IPs.",
        "risky_value": 1
    },
    "suspicious_tld": {
        "label": "Suspicious TLD",
        "flag_0_msg": "Top-level domain appears normal.",
        "flag_1_msg": "Suspicious TLD detected (e.g. .xyz, .tk, .ml) — commonly abused by attackers.",
        "risky_value": 1
    },
}


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _evaluate_numeric_feature(name, value, config):
    if value >= config["high"]:
        severity = "high"
        message = config["high_msg"]
    elif value >= config["medium"]:
        severity = "medium"
        message = config["medium_msg"]
    else:
        severity = "low"
        message = config["safe_msg"]

    return {
        "feature": name,
        "label": config["label"],
        "value": value,
        "severity": severity,
        "message": message
    }


def _evaluate_binary_feature(name, value, config):
    is_risky = value == config["risky_value"]
    severity = "high" if is_risky else "low"
    message = config["flag_1_msg"] if value == 1 else config["flag_0_msg"]

    return {
        "feature": name,
        "label": config["label"],
        "value": value,
        "severity": severity,
        "message": message
    }


def _build_summary(prediction, risk_score, high_count, medium_count):
    if prediction == "safe" and risk_score < 20:
        return "This URL appears safe. No significant risk indicators were detected."

    if prediction == "phishing":
        base = "This URL shows strong signs of a phishing attempt."
    elif prediction == "malware":
        base = "This URL is likely associated with malware distribution."
    elif prediction == "defacement":
        base = "This URL may be linked to a defaced or compromised website."
    else:
        base = "This URL has been flagged as potentially unsafe."

    if high_count >= 3:
        detail = f" {high_count} high-severity indicators were detected."
    elif high_count >= 1:
        detail = f" {high_count} high-severity indicator(s) and {medium_count} medium-severity indicator(s) found."
    elif medium_count >= 2:
        detail = f" {medium_count} medium-severity indicators were detected."
    else:
        detail = " Exercise caution before visiting this URL."

    return base + detail


def explain(prediction, features):
    explanations = []

    for name, config in FEATURE_THRESHOLDS.items():
        if name in features:
            result = _evaluate_numeric_feature(name, features[name], config)
            explanations.append(result)

    for name, config in BINARY_FLAGS.items():
        if name in features:
            result = _evaluate_binary_feature(name, features[name], config)
            explanations.append(result)

    explanations.sort(key=lambda x: SEVERITY_ORDER[x["severity"]])

    high_count = sum(1 for e in explanations if e["severity"] == "high")
    medium_count = sum(1 for e in explanations if e["severity"] == "medium")

    # Risk score passed in from predictor, recalculate counts for summary
    risk_score_approx = (high_count * 25) + (medium_count * 10)
    risk_score_approx = min(100, risk_score_approx)

    summary = _build_summary(prediction, risk_score_approx, high_count, medium_count)

    return {
        "summary": summary,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": len(explanations) - high_count - medium_count,
        "factors": explanations
    }