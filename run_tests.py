"""Quick test runner — run with: python run_tests.py"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from phishing_detector.detector import analyze

cases = [
    # (description, text, expect_high_risk, expected_category_substring)
    ("Classic phishing email",
     "URGENT: Your PayPal account has been suspended. Verify your credentials immediately: http://paypal-secure-login.xyz/confirm",
     True, "Phishing"),
    ("Credential harvesting",
     "Please enter your password and confirm your account details to avoid suspension.",
     False, "Credential"),
    ("Prize scam",
     "Congratulations! You've won a free iPhone. Claim your reward now before it expires!",
     False, "Reward"),
    ("Safe message",
     "Hi, hope you're doing well! Let's catch up for coffee next Tuesday.",
     False, "Safe"),
    ("Empty input", "", False, "No Input"),
    ("IP address URL",
     "Click here to verify: http://192.168.10.5/login",
     False, "IP"),
    ("Suspicious TLD",
     "Visit http://mybank.tk to reset your password.",
     False, "TLD"),
    ("URL shortener",
     "Reset your password here: https://bit.ly/3xR7abc",
     False, "Shortener"),
    ("Financial info request",
     "Please provide your credit card number and CVV to complete verification.",
     False, "Financial"),
]

passed = failed = 0
for desc, text, expect_high, keyword in cases:
    r = analyze(text)
    cats = " ".join([i.category for i in r.indicators]) + " " + r.verdict
    if expect_high:
        ok = r.risk_score >= 60
    else:
        ok = keyword.lower() in cats.lower()
    
    status = "PASS" if ok else "FAIL"
    print(f"  {'✅' if ok else '❌'}  {status}  {desc}  [score={r.risk_score}, verdict={r.verdict}]")
    if ok: passed += 1
    else:
        failed += 1
        print(f"         Expected keyword '{keyword}' in: '{cats}'")

print(f"\n  Results: {passed} passed, {failed} failed out of {len(cases)} tests.")
