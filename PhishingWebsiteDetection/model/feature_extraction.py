import re
import math
import tldextract
from urllib.parse import urlparse


# ---------- ENTROPY CALCULATION ----------
def calculate_entropy(text):

    if not text:
        return 0

    prob = [float(text.count(c)) / len(text)
            for c in dict.fromkeys(text)]

    return -sum([p * math.log2(p) for p in prob])


# ---------- FEATURE EXTRACTION ----------
def extract_features_with_names(url):

    url = url.strip().lower()

    # Normalize URL
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = parsed.netloc
    path = parsed.path

    ext = tldextract.extract(url)

    domain = ext.domain
    subdomain = ext.subdomain
    suffix = ext.suffix

    ip_pattern = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"

    phishing_keywords = [
        "login", "secure", "account", "update", "verify",
        "signin", "bank", "confirm", "password", "paypal"
    ]

    keyword_count = sum(1 for w in phishing_keywords if w in url)

    suspicious_tlds = ["xyz", "tk", "ml", "ga", "cf", "gq", "top"]
    suspicious_tld_flag = 1 if suffix in suspicious_tlds else 0

    features = {

        "URL length": len(url),
        "Very long URL": int(len(url) > 75),
        "Dot count": url.count("."),
        "Slash count": url.count("/"),
        "Hyphen count": url.count("-"),
        "Excessive hyphen": int(url.count("-") > 2),
        "At symbol present": int("@" in url),
        "Has IP address": int(bool(re.search(ip_pattern, url))),
        "Uses HTTPS": int(url.startswith("https")),
        "Hostname length": len(hostname),
        "Hostname dot count": hostname.count("."),
        "Domain length": len(domain),
        "Subdomain length": len(subdomain),
        "Has subdomain": int(len(subdomain) > 0),
        "Path length": len(path),
        "Digit count in URL": sum(c.isdigit() for c in url),
        "Special character count":
            len(re.findall(r"[!@#$%^&*(),?\":{}|<>]", url)),
        "URL entropy": calculate_entropy(url),
        "Phishing keyword count": keyword_count,
        "Has phishing keyword": int(keyword_count > 0),
        "Suspicious TLD": suspicious_tld_flag
    }

    return features


# ---------- FIXED FEATURE ORDER ----------
FEATURE_ORDER = list(
    extract_features_with_names("http://example.com").keys()
)


# ---------- ML INPUT FORMAT ----------
def extract_features(url):

    f = extract_features_with_names(url)

    return [f[key] for key in FEATURE_ORDER]


# ---------- EXPLAIN FEATURES ----------
def explain_features(feature_dict):

    reasons = []

    if feature_dict["URL length"] > 75:
        reasons.append("Long URL detected")

    if feature_dict["Dot count"] > 3:
        reasons.append("Too many dots (possible subdomains)")

    if feature_dict["Hyphen count"] > 2:
        reasons.append("Excessive hyphens in URL")

    if feature_dict["Has phishing keyword"] == 1:
        reasons.append("Phishing keywords detected")

    if feature_dict["Suspicious TLD"] == 1:
        reasons.append("Suspicious domain extension")

    if feature_dict["Has IP address"] == 1:
        reasons.append("IP address used instead of domain")

    if feature_dict["URL entropy"] > 4.5:
        reasons.append("High randomness in URL")

    if feature_dict["Uses HTTPS"] == 0:
        reasons.append("Does not use HTTPS")

    if not reasons:
        reasons.append("No major phishing indicators found")

    return reasons