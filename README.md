# 🛡️ AI Phishing Detection Chatbot

A beginner-friendly AI chatbot that detects phishing emails, SMS scams, and suspicious URLs using Python and NLP-style rule matching — no paid APIs or advanced infrastructure required.

---

## What It Does

Paste any suspicious message or link and the chatbot will:
- Assign a **risk score** (0–100)
- Return a **verdict**: 🚨 Phishing / ⚠️ Suspicious / ✅ Likely Safe
- List every **phishing indicator** found with severity levels
- Provide a **plain-English summary** and an educational tip

---

## Project Structure

```
project 3/
├── main.py                        ← Entry point (run this)
├── run_tests.py                   ← Quick test runner
├── README.md
├── phishing_detector/
│   ├── __init__.py
│   ├── detector.py                ← Core detection engine
│   └── chatbot.py                 ← Chat interface & formatting
└── tests/
    └── test_detector.py           ← Full unit tests
```

---

## Requirements

- Python 3.8 or higher
- No external libraries needed — uses only the Python standard library

---

## How to Run

```bash
python main.py
```

Then paste any email, SMS, or URL at the `You:` prompt.

---

## Chatbot Commands

| Command   | Action                          |
|-----------|---------------------------------|
| `help`    | Show usage guide and tips       |
| `history` | Show previous analyses          |
| `clear`   | Clear analysis history          |
| `quit`    | Exit the chatbot                |

---

## What Gets Detected

| Category                   | Severity | Example Signal                             |
|----------------------------|----------|--------------------------------------------|
| Urgency / Pressure         | Medium   | "Act now", "expires in 24 hours"           |
| Credential Harvesting      | High     | "Enter your password to verify"            |
| Too-Good-To-Be-True Reward | Medium   | "Congratulations! You've won a prize"      |
| Threat / Fear Tactics      | High     | "Your account has been hacked"             |
| Brand Impersonation        | High     | Fake Apple, PayPal, Microsoft messages     |
| Financial Info Request     | High     | Asking for credit card / CVV               |
| Domain Spoofing            | High     | paypal.verify.evil.com                     |
| Suspicious TLD             | High     | `.xyz`, `.tk`, `.top`, `.click`            |
| URL Shortener              | Medium   | bit.ly, tinyurl.com                        |
| IP Address URL             | High     | http://192.168.1.1/login                   |
| Excessive Subdomains       | Medium   | a.b.c.d.example.com                        |

---

## Example Session

```
You: URGENT: Your PayPal account has been suspended. Verify your credentials at http://paypal-secure.xyz/confirm

──────────────────────────────────────────────────────
  Verdict    : 🚨 Phishing
  Risk Score : 80/100  ████████░░
──────────────────────────────────────────────────────
  Indicators Found:
    🔴 [HIGH] Credential Harvesting
         → Message asks for login or personal credentials
    🔴 [HIGH] Brand Impersonation
         → Message may be impersonating a well-known brand
    🔴 [HIGH] Domain Spoofing
         → Brand name 'paypal' appears in URL but domain is not official
    🔴 [HIGH] Suspicious TLD
         → Domain uses a high-risk TLD: '.xyz'
    🟡 [MEDIUM] Urgency / Pressure
         → Urgency language detected
──────────────────────────────────────────────────────
  Summary: Do NOT click any links, provide any information, or reply.
──────────────────────────────────────────────────────
```

---

## Run Tests

```bash
python run_tests.py
```
