"""
phishing_detector/detector.py
Core phishing detection engine — rules + NLP heuristics.
"""

import re
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import List, Tuple


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Indicator:
    """A single phishing indicator found in the input."""
    category: str       # e.g. "Urgency", "Suspicious URL"
    description: str    # human-readable explanation
    severity: str       # "high" | "medium" | "low"


@dataclass
class AnalysisResult:
    """Full analysis result returned to the chatbot."""
    verdict: str                        # "Phishing", "Suspicious", "Likely Safe"
    risk_score: int                     # 0-100
    indicators: List[Indicator] = field(default_factory=list)
    summary: str = ""


# ---------------------------------------------------------------------------
# Pattern banks
# ---------------------------------------------------------------------------

URGENCY_PATTERNS = [
    r"\bact\s+now\b", r"\burgent\b", r"\bimmediately\b",
    r"\bexpires?\s+(today|soon|in\s+\d+\s+hours?)\b",
    r"\byour\s+account\s+(will\s+be\s+)?suspended\b",
    r"\blimited\s+time\b", r"\bwithin\s+\d+\s+hours?\b",
    r"\bverify\s+immediately\b", r"\baction\s+required\b",
]

CREDENTIAL_PATTERNS = [
    r"\benter\s+your\s+(password|credentials|login|username)\b",
    r"\bconfirm\s+your\s+(account|identity|details|info)\b",
    r"\bupdate\s+your\s+(payment|billing|credit\s+card)\b",
    r"\bsign\s+in\s+to\s+verify\b",
    r"\bprovide\s+your\s+(ssn|social\s+security|bank\s+account)\b",
]

REWARD_PATTERNS = [
    r"\byou('ve|\s+have)\s+won\b", r"\bcongratulations!?\b",
    r"\bfree\s+(gift|prize|iphone|money|cash)\b",
    r"\bclaim\s+your\s+(reward|prize|gift)\b",
    r"\b\$\d+[\.,]?\d*\s*(reward|cash|gift)\b",
    r"\blottery\b", r"\bsweepstakes\b",
]

THREAT_PATTERNS = [
    r"\byour\s+account\s+(has\s+been\s+)?(hacked|compromised|breached)\b",
    r"\bunusual\s+(activity|login|sign-in)\b",
    r"\bsuspicious\s+(activity|transaction|login)\b",
    r"\bwe\s+detected\b",
    r"\bsecurity\s+alert\b",
]

IMPERSONATION_PATTERNS = [
    r"\b(apple|microsoft|google|amazon|paypal|netflix|facebook|instagram|irs|fbi|interpol)\b",
    r"\btech\s+support\b",
    r"\bcustomer\s+service\s+team\b",
    r"\bofficial\s+(notice|alert|message)\b",
]

SUSPICIOUS_URL_KEYWORDS = [
    "login", "verify", "secure", "update", "account",
    "confirm", "banking", "paypal", "apple", "amazon",
    "microsoft", "google", "support", "help", "password",
]

KNOWN_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "goo.gl",
    "buff.ly", "short.io", "rebrand.ly", "is.gd", "v.gd",
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf",
    ".gq", ".work", ".loan", ".win", ".bid", ".stream",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _find_urls(text: str) -> List[str]:
    """Extract all URLs from text."""
    pattern = r'https?://[^\s<>"\'()]+'
    return re.findall(pattern, text, flags=re.IGNORECASE)


def _score_to_verdict(score: int) -> str:
    if score >= 60:
        return "🚨 Phishing"
    if score >= 30:
        return "⚠️  Suspicious"
    return "✅ Likely Safe"


# ---------------------------------------------------------------------------
# Analysis functions
# ---------------------------------------------------------------------------

def _check_text_patterns(text: str) -> List[Tuple[Indicator, int]]:
    """Return (indicator, score_contribution) pairs from text pattern checks."""
    findings = []
    lower = text.lower()

    for pattern in URGENCY_PATTERNS:
        if re.search(pattern, lower):
            findings.append((
                Indicator("Urgency / Pressure", f"Urgency language detected: '{pattern}'", "medium"),
                10
            ))
            break  # count once per category

    for pattern in CREDENTIAL_PATTERNS:
        if re.search(pattern, lower):
            findings.append((
                Indicator("Credential Harvesting", "Message asks for login or personal credentials", "high"),
                25
            ))
            break

    for pattern in REWARD_PATTERNS:
        if re.search(pattern, lower):
            findings.append((
                Indicator("Too-Good-To-Be-True Reward", "Message promises prizes or free rewards", "medium"),
                15
            ))
            break

    for pattern in THREAT_PATTERNS:
        if re.search(pattern, lower):
            findings.append((
                Indicator("Threat / Fear Tactics", "Message uses fear or security-threat language", "high"),
                20
            ))
            break

    for pattern in IMPERSONATION_PATTERNS:
        if re.search(pattern, lower):
            findings.append((
                Indicator("Brand Impersonation", "Message may be impersonating a well-known brand or authority", "high"),
                20
            ))
            break

    # Generic personal info request
    if re.search(r"\b(credit card|card number|cvv|expiry date|pin\b)", lower):
        findings.append((
            Indicator("Financial Info Request", "Message requests credit card or financial details", "high"),
            30
        ))

    return findings


def _check_urls(text: str) -> List[Tuple[Indicator, int]]:
    """Analyse URLs found in the text."""
    findings = []
    urls = _find_urls(text)

    if not urls:
        # Check for bare domains / obfuscated links
        if re.search(r'https?://', text, re.IGNORECASE) is None and \
           re.search(r'\b\w+\.(com|net|org|io|xyz|top|tk)\b', text, re.IGNORECASE):
            findings.append((
                Indicator("Bare Domain Detected", "A domain was mentioned without a full URL — could be obfuscated", "low"),
                5
            ))
        return findings

    for url in urls:
        parsed = urlparse(url)
        host = parsed.netloc.lower()

        # URL shortener
        for shortener in KNOWN_SHORTENERS:
            if shortener in host:
                findings.append((
                    Indicator("URL Shortener", f"Shortened URL detected ({shortener}) — destination is hidden", "medium"),
                    15
                ))
                break

        # Suspicious TLD
        for tld in SUSPICIOUS_TLDS:
            if host.endswith(tld):
                findings.append((
                    Indicator("Suspicious TLD", f"Domain uses a high-risk TLD: '{tld}'", "high"),
                    20
                ))
                break

        # IP address instead of domain
        if re.match(r'\d{1,3}(\.\d{1,3}){3}', host):
            findings.append((
                Indicator("IP Address URL", "URL uses a raw IP address instead of a domain name", "high"),
                25
            ))

        # Excessive subdomains (e.g. paypal.com.evil.com)
        parts = host.split(".")
        if len(parts) >= 4:
            findings.append((
                Indicator("Excessive Subdomains", f"URL has many subdomains — possible domain spoofing: {host}", "medium"),
                15
            ))

        # Brand name in subdomain but different root domain
        for keyword in ["paypal", "apple", "amazon", "google", "microsoft", "netflix", "facebook"]:
            if keyword in host and not host.endswith(f"{keyword}.com"):
                findings.append((
                    Indicator("Domain Spoofing", f"Brand name '{keyword}' appears in URL but domain is not official", "high"),
                    25
                ))
                break

        # Suspicious path keywords
        path = parsed.path.lower()
        for kw in SUSPICIOUS_URL_KEYWORDS:
            if kw in path:
                findings.append((
                    Indicator("Suspicious URL Path", f"URL path contains sensitive keyword: '{kw}'", "low"),
                    5
                ))
                break

        # Encoded characters in URL
        if "%" in url and re.search(r'%[0-9a-fA-F]{2}', url):
            findings.append((
                Indicator("URL Encoding", "URL contains percent-encoded characters — may be obfuscating destination", "low"),
                5
            ))

    return findings


def _build_summary(verdict: str, indicators: List[Indicator]) -> str:
    if not indicators:
        return "No phishing indicators were found. The message appears safe, but always stay cautious."

    cats = [i.category for i in indicators]
    high = [i for i in indicators if i.severity == "high"]

    lines = [f"Analysis found {len(indicators)} indicator(s): {', '.join(cats)}."]
    if high:
        lines.append(f"High-severity issues: {', '.join(i.category for i in high)}.")
    if "Phishing" in verdict:
        lines.append("Do NOT click any links, provide any information, or reply to this message.")
    elif "Suspicious" in verdict:
        lines.append("Treat with caution. Verify through official channels before acting.")
    else:
        lines.append("No strong phishing signals found, but remain vigilant.")
    return " ".join(lines)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze(text: str) -> AnalysisResult:
    """
    Analyze text (email body, SMS, URL) for phishing indicators.
    Returns an AnalysisResult with verdict, score, indicators, and summary.
    """
    if not text or not text.strip():
        return AnalysisResult(
            verdict="⚠️  No Input",
            risk_score=0,
            summary="Please provide some text, an email, or a URL to analyze."
        )

    all_findings: List[Tuple[Indicator, int]] = []
    all_findings.extend(_check_text_patterns(text))
    all_findings.extend(_check_urls(text))

    # Deduplicate by category (keep highest score per category)
    seen: dict = {}
    for indicator, score in all_findings:
        if indicator.category not in seen or score > seen[indicator.category][1]:
            seen[indicator.category] = (indicator, score)

    indicators = [v[0] for v in seen.values()]
    risk_score = min(100, sum(v[1] for v in seen.values()))

    verdict = _score_to_verdict(risk_score)
    summary = _build_summary(verdict, indicators)

    return AnalysisResult(
        verdict=verdict,
        risk_score=risk_score,
        indicators=indicators,
        summary=summary,
    )
