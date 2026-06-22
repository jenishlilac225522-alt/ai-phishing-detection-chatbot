"""
phishing_detector/chatbot.py
Conversational chatbot interface for the phishing detector.
"""

from .detector import analyze, AnalysisResult


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

SEVERITY_EMOJI = {"high": "🔴", "medium": "🟡", "low": "🟢"}

BANNER = """
╔══════════════════════════════════════════════════════╗
║       🛡️  AI Phishing Detection Chatbot  🛡️          ║
║  Paste an email, SMS, or URL to check for phishing.  ║
║  Type  help  for tips  |  Type  quit  to exit.       ║
╚══════════════════════════════════════════════════════╝
"""

HELP_TEXT = """
📖  How to use this chatbot
──────────────────────────
• Paste any suspicious email text, SMS message, or URL and press Enter.
• The AI will analyze it and return a risk verdict with explanations.

🔍  What gets checked
──────────────────────
  ✔ Urgency / pressure language
  ✔ Credential or personal info requests
  ✔ Too-good-to-be-true rewards
  ✔ Threat / fear tactics
  ✔ Brand impersonation (Apple, PayPal, etc.)
  ✔ Suspicious URLs, TLDs, and domain spoofing
  ✔ URL shorteners and IP-based links

💡  Tips
────────
  • For best results, paste the FULL message including any links.
  • Even a "✅ Likely Safe" result doesn't guarantee 100% safety.
  • When in doubt, contact the sender via official channels.

Commands: help | quit | clear
"""


def _format_result(result: AnalysisResult) -> str:
    lines = []
    lines.append("\n" + "─" * 54)
    lines.append(f"  Verdict    : {result.verdict}")
    lines.append(f"  Risk Score : {result.risk_score}/100  {_risk_bar(result.risk_score)}")
    lines.append("─" * 54)

    if result.indicators:
        lines.append("  Indicators Found:")
        for ind in result.indicators:
            emoji = SEVERITY_EMOJI.get(ind.severity, "⚪")
            lines.append(f"    {emoji} [{ind.severity.upper()}] {ind.category}")
            lines.append(f"         → {ind.description}")
    else:
        lines.append("  No phishing indicators detected.")

    lines.append("─" * 54)
    lines.append(f"  Summary: {result.summary}")
    lines.append("─" * 54 + "\n")
    return "\n".join(lines)


def _risk_bar(score: int) -> str:
    """Visual risk bar: ████░░░░░░"""
    filled = round(score / 10)
    empty = 10 - filled
    return "█" * filled + "░" * empty


def _education_tip(result: AnalysisResult) -> str:
    """Return a short educational tip based on what was found."""
    tips = {
        "Urgency / Pressure": (
            "📚  Tip: Legitimate companies rarely use extreme urgency. "
            "A real bank will give you days, not hours."
        ),
        "Credential Harvesting": (
            "📚  Tip: Never enter passwords or PINs on a page you reached "
            "via a link in an email or SMS. Go directly to the official website."
        ),
        "Too-Good-To-Be-True Reward": (
            "📚  Tip: If something sounds too good to be true, it almost always is. "
            "Verify prize claims directly with the official organization."
        ),
        "Threat / Fear Tactics": (
            "📚  Tip: Scammers use fear to make you act before you think. "
            "Pause, take a breath, and verify independently."
        ),
        "Brand Impersonation": (
            "📚  Tip: Always check the actual sender email address — not just the display name. "
            "Real Apple/Google emails come from official domains only."
        ),
        "Domain Spoofing": (
            "📚  Tip: Check the full domain carefully. "
            "'apple-support.login.evil.com' is NOT Apple's website."
        ),
        "URL Shortener": (
            "📚  Tip: Use a link expander (e.g. checkshorturl.com) to see "
            "where a shortened URL actually leads before clicking."
        ),
    }
    for ind in result.indicators:
        if ind.category in tips:
            return tips[ind.category]
    return ""


# ---------------------------------------------------------------------------
# Chatbot session
# ---------------------------------------------------------------------------

class PhishingChatbot:
    def __init__(self):
        self.history: list = []   # list of (user_input, result)

    def process(self, user_input: str) -> str:
        """Process a single user message and return the chatbot response."""
        stripped = user_input.strip()

        if not stripped:
            return "Please paste an email, SMS, or URL to analyze. Type 'help' for guidance."

        cmd = stripped.lower()

        if cmd in ("quit", "exit", "bye"):
            return "__QUIT__"

        if cmd == "help":
            return HELP_TEXT

        if cmd == "clear":
            self.history.clear()
            return "🗑️  History cleared. Ready to analyze new messages.\n"

        if cmd == "history":
            if not self.history:
                return "No analysis history yet.\n"
            lines = [f"\n📋  Last {len(self.history)} analysis(es):"]
            for i, (inp, res) in enumerate(self.history, 1):
                preview = inp[:60].replace("\n", " ") + ("…" if len(inp) > 60 else "")
                lines.append(f"  {i}. [{res.verdict}] \"{preview}\"")
            return "\n".join(lines) + "\n"

        # Run analysis
        result = analyze(stripped)
        self.history.append((stripped, result))

        response = _format_result(result)
        tip = _education_tip(result)
        if tip:
            response += tip + "\n"
        return response


# ---------------------------------------------------------------------------
# Run loop (used by main.py)
# ---------------------------------------------------------------------------

def run_chatbot():
    print(BANNER)
    bot = PhishingChatbot()

    while True:
        try:
            user_input = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n\n👋  Stay safe online! Goodbye.")
            break

        if not user_input:
            continue

        response = bot.process(user_input)

        if response == "__QUIT__":
            print("\n👋  Stay safe online! Goodbye.")
            break

        print(response)
