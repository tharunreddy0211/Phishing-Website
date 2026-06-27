# model/cybersecurity_checks.py

import re

SUSPICIOUS_TLDS = ["xyz", "tk", "ml", "ga"]

PHISHING_KEYWORDS = [
    "login", "verify", "secure", "account", "update"
]

def security_analysis(url):

    score = 0
    url = url.lower()

    # Keyword detection
    if any(word in url for word in PHISHING_KEYWORDS):
        score += 15

    # Suspicious TLD (improved)
    if any("." + tld in url for tld in SUSPICIOUS_TLDS):
        score += 20

    # IP address detection
    if re.search(r"\d+\.\d+\.\d+\.\d+", url):
        score += 20

    # Very long URL
    if len(url) > 75:
        score += 10

    return score