"""
XSS Detection & Sanitization Dashboard — Flask Backend
"""

from flask import Flask, request, jsonify
from flask_cors import CORS

from detector import detect_xss
from sanitizer import sanitize_input
from logger import add_log, get_logs, get_stats, clear_logs

# ── App Initialization ───────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)  # Allow React frontend to call the API


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route('/api/analyze', methods=['POST'])
def analyze():
    """Detect XSS in user input, sanitize it, and log the result."""
    data = request.get_json(silent=True)
    if not data or 'text' not in data:
        return jsonify({'error': 'Missing "text" field in request body'}), 400

    text = data['text']
    if not text.strip():
        return jsonify({'error': 'Input text cannot be empty'}), 400

    # 1. Detect
    detection = detect_xss(text)

    # 2. Sanitize
    sanitization = sanitize_input(text)

    # 3. Build response
    status = 'malicious' if detection['is_malicious'] else 'safe'
    result = {
        'status': status,
        'attack_type': detection['attack_type'],
        'risk_level': detection['risk_level'],
        'matched_patterns': detection['matched_patterns'],
        'sanitized_output': sanitization['sanitized_text'],
        'changes_made': sanitization['changes_made'],
        'original_input': text,
    }

    # 4. Log
    add_log({
        'input': text,
        'status': status,
        'attack_type': detection['attack_type'],
        'risk_level': detection['risk_level'],
        'matched_patterns': detection['matched_patterns'],
        'sanitized_output': sanitization['sanitized_text'],
    })

    return jsonify(result), 200


@app.route('/api/logs', methods=['GET'])
def logs():
    """Return recent analysis logs."""
    limit = request.args.get('limit', 50, type=int)
    return jsonify(get_logs(limit)), 200


@app.route('/api/stats', methods=['GET'])
def stats():
    """Return aggregate statistics."""
    return jsonify(get_stats()), 200


@app.route('/api/logs', methods=['DELETE'])
def clear():
    """Clear all logs."""
    return jsonify(clear_logs()), 200


@app.route('/api/health', methods=['GET'])
def health():
    """Health check endpoint."""
    return jsonify({'status': 'ok', 'service': 'XSS Detection API'}), 200


# ── Main ─────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True, port=5000)
