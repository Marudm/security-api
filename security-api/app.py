from flask import Flask, jsonify, request
import re
import ipaddress
from datetime import datetime

app = Flask(__name__)

def analyze_ip(ip):
    try:
        obj = ipaddress.ip_address(ip)
        is_private = obj.is_private
        is_loopback = obj.is_loopback
        is_multicast = obj.is_multicast
        risk = "LOW"
        flags = []
        if is_private:
            flags.append("Private IP")
        if is_loopback:
            flags.append("Loopback")
            risk = "INFO"
        if is_multicast:
            flags.append("Multicast")
            risk = "MEDIUM"
        # Suspicious ranges
        suspicious = ["185.220.", "45.33.", "198.51.", "103.21."]
        for s in suspicious:
            if ip.startswith(s):
                flags.append("Known malicious range")
                risk = "HIGH"
        return {"ip": ip, "valid": True, "private": is_private,
                "risk": risk, "flags": flags}
    except ValueError:
        return {"ip": ip, "valid": False, "error": "Invalid IP address"}

def analyze_log_line(line):
    alerts = []
    if re.search(r"Failed password", line, re.IGNORECASE):
        alerts.append("SSH brute force attempt detected")
    if re.search(r"Accepted password", line, re.IGNORECASE):
        alerts.append("Successful SSH login")
    if re.search(r"sudo.*COMMAND", line, re.IGNORECASE):
        alerts.append("Privilege escalation detected")
    if re.search(r"curl|wget|ftp", line, re.IGNORECASE):
        alerts.append("Possible data exfiltration")
    if re.search(r"/etc/shadow|/etc/passwd", line, re.IGNORECASE):
        alerts.append("Sensitive file access")
    severity = "HIGH" if len(alerts) > 1 else "MEDIUM" if alerts else "LOW"
    return {"line": line[:100], "alerts": alerts, "severity": severity}

@app.route("/")
def index():
    return jsonify({
        "name": "Security Analysis API",
        "version": "1.0",
        "author": "Marina Della Mattia",
        "github": "github.com/Marudm",
        "endpoints": {
            "GET /health": "Health check",
            "POST /analyze/ip": "Analyze IP address",
            "POST /analyze/log": "Analyze log line",
        }
    })

@app.route("/health")
def health():
    return jsonify({"status": "ok", "timestamp": datetime.now().isoformat()})

@app.route("/analyze/ip", methods=["POST"])
def analyze_ip_endpoint():
    data = request.get_json()
    if not data or "ip" not in data:
        return jsonify({"error": "Missing 'ip' field"}), 400
    return jsonify(analyze_ip(data["ip"]))

@app.route("/analyze/log", methods=["POST"])
def analyze_log_endpoint():
    data = request.get_json()
    if not data or "line" not in data:
        return jsonify({"error": "Missing 'line' field"}), 400
    return jsonify(analyze_log_line(data["line"]))

@app.route("/analyze/bulk", methods=["POST"])
def analyze_bulk():
    data = request.get_json()
    if not data or "lines" not in data:
        return jsonify({"error": "Missing 'lines' field"}), 400
    results = [analyze_log_line(line) for line in data["lines"]]
    high = sum(1 for r in results if r["severity"] == "HIGH")
    medium = sum(1 for r in results if r["severity"] == "MEDIUM")
    return jsonify({
        "total": len(results),
        "summary": {"HIGH": high, "MEDIUM": medium, "LOW": len(results)-high-medium},
        "results": results
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)