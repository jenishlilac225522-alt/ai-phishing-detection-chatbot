"""
app.py — Flask backend for the AI Phishing Detection Chatbot UI.

Run:
    python app.py
Then open:  http://127.0.0.1:5000
"""

from flask import Flask, request, jsonify, send_from_directory
import os, sys

# Make sure the phishing_detector package is importable
sys.path.insert(0, os.path.dirname(__file__))
from phishing_detector.detector import analyze

app = Flask(__name__, static_folder="static", template_folder="static")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/analyze", methods=["POST"])
def analyze_route():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "").strip()

    if not text:
        return jsonify({"error": "No text provided."}), 400

    result = analyze(text)

    indicators = [
        {
            "category": ind.category,
            "description": ind.description,
            "severity": ind.severity,
        }
        for ind in result.indicators
    ]

    return jsonify({
        "verdict": result.verdict,
        "risk_score": result.risk_score,
        "indicators": indicators,
        "summary": result.summary,
    })


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n  🛡️  Phishing Detector UI running at http://127.0.0.1:5000\n")
    app.run(debug=True, port=5000)
