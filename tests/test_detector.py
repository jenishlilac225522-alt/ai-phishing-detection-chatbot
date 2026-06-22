"""
tests/test_detector.py
Unit tests for the phishing detection engine.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phishing_detector.detector import analyze


# ---------------------------------------------------------------------------
# Phishing cases — should score high
# ---------------------------------------------------------------------------

def test_classic_phishing_email():
    text = (
        "URGENT: Your PayPal account has been suspended. "
        "Please verify your credentials immediately by clicking: "
        "http://paypal-secure-login.xyz/confirm?user=123"
    )
    result = analyze(text)
    assert result.risk_score >= 60, f"Expected high risk, got {result.risk_score}"
    assert "Phishing" in result.verdict


def test_credential_harvesting():
    text = "Please enter your password and confirm your account details to avoid suspension."
    result = analyze(text)
    assert result.risk_score >= 25
    categories = [i.category for i in result.indicators]
    assert "Credential Harvesting" in categories


def test_prize_scam():
    text = "Congratulations! You've won a free iPhone. Claim your reward now before it expires!"
    result = analyze(text)
    assert result.risk_score >= 20
    categories = [i.category for i in result.indicators]
    assert "Too-Good-To-Be-True Reward" in categories or "Urgency / Pressure" in categories


def test_threat_language():
    text = "We detected unusual activity on your account. Act now or it will be closed."
    result = analyze(text)
    assert result.risk_score >= 20
    categories = [i.category for i in result.indicators]
    assert "Threat / Fear Tactics" in categories or "Urgency / Pressure" in categories


def test_ip_address_url():
    text = "Click here to verify: http://192.168.10.5/login"
    result = analyze(text)
    categories = [i.category for i in result.indicators]
    assert "IP Address URL" in categories


def test_suspicious_tld():
    text = "Visit http://mybank.tk to reset your password."
    result = analyze(text)
    categories = [i.category for i in result.indicators]
    assert "Suspicious TLD" in categories


def test_domain_spoofing():
    text = "Your Apple ID requires verification: http://apple.verify.login.evil.com"
    result = analyze(text)
    categories = [i.category for i in result.indicators]
    assert "Domain Spoofing" in categories or "Excessive Subdomains" in categories


def test_url_shortener():
    text = "Reset your password here: https://bit.ly/3xR7abc"
    result = analyze(text)
    categories = [i.category for i in result.indicators]
    assert "URL Shortener" in categories


def test_financial_info_request():
    text = "Please provide your credit card number and CVV to complete verification."
    result = analyze(text)
    categories = [i.category for i in result.indicators]
    assert "Financial Info Request" in categories
    assert result.risk_score >= 30


# ---------------------------------------------------------------------------
# Safe cases — should score low
# ---------------------------------------------------------------------------

def test_safe_message():
    text = "Hi, hope you're doing well! Let's catch up for coffee next Tuesday."
    result = analyze(text)
    assert result.risk_score < 30
    assert "Safe" in result.verdict


def test_safe_url():
    text = "Check out the latest Python docs at https://docs.python.org/3/"
    result = analyze(text)
    assert result.risk_score < 30


def test_empty_input():
    result = analyze("")
    assert result.risk_score == 0
    assert "No Input" in result.verdict


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

def test_whitespace_only():
    result = analyze("   \n  ")
    assert result.risk_score == 0


def test_risk_score_capped_at_100():
    text = (
        "URGENT: Your account has been hacked! Confirm your password, credit card, and CVV. "
        "You've won a free prize! Click http://192.168.1.1/login?verify=1 now!"
    )
    result = analyze(text)
    assert result.risk_score <= 100


def test_result_has_summary():
    text = "Verify your account: http://bit.ly/scam123"
    result = analyze(text)
    assert isinstance(result.summary, str)
    assert len(result.summary) > 0


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [
        test_classic_phishing_email,
        test_credential_harvesting,
        test_prize_scam,
        test_threat_language,
        test_ip_address_url,
        test_suspicious_tld,
        test_domain_spoofing,
        test_url_shortener,
        test_financial_info_request,
        test_safe_message,
        test_safe_url,
        test_empty_input,
        test_whitespace_only,
        test_risk_score_capped_at_100,
        test_result_has_summary,
    ]

    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"  ✅  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  ❌  FAIL  {t.__name__}  —  {e}")
            failed += 1

    print(f"\n  Results: {passed} passed, {failed} failed out of {len(tests)} tests.")
