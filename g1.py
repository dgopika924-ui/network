import hashlib
import random
from datetime import datetime
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

app = Flask(__name__)
CORS(app)  # Allows the HTML file to communicate with Flask


@app.route("/")
def serve_frontend():
    return send_from_directory(".", "index.html")


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/api/scan", methods=["POST"])
def scan_target():
    data = request.get_json()
    target = data.get("target", "").lower()

    risk_score = 10
    flags = []

    suspicious_keywords = ["login", "verify", "update", "bank", "free", "admin"]
    suspicious_tlds = [".xyz", ".top", ".tk", ".ru", ".zip"]

    if target.startswith("http://"):
        risk_score += 25
        flags.append("Unencrypted HTTP")

    for kw in suspicious_keywords:
        if kw in target:
            risk_score += 20
            flags.append(f"Phishing keyword: '{kw}'")

    for tld in suspicious_tlds:
        if target.endswith(tld):
            risk_score += 30
            flags.append(f"High-risk TLD: '{tld}'")

    risk_score = min(risk_score, 100)
    verdict = (
        "MALICIOUS"
        if risk_score >= 70
        else ("SUSPICIOUS" if risk_score >= 40 else "CLEAN")
    )

    return jsonify(
        {
            "target": target,
            "risk_score": risk_score,
            "verdict": verdict,
            "flags": flags,
        }
    )


@app.route("/api/audit-password", methods=["POST"])
def audit_password():
    data = request.get_json()
    pwd = data.get("password", "")

    sha_hash = hashlib.sha256(pwd.encode()).hexdigest()
    common_passwords = ["123456", "password", "admin", "qwerty", "letmein"]

    if pwd.lower() in common_passwords or len(pwd) < 8:
        status = "COMPROMISED / WEAK"
        advice = "Use 14+ characters with mixed case, numbers, and symbols."
    elif len(pwd) < 12:
        status = "MODERATE"
        advice = "Increase length to 14+ characters to resist brute-force."
    else:
        status = "STRONG"
        advice = "Good complexity. Ensure MFA is enabled."

    return jsonify(
        {"sha256_prefix": sha_hash[:1