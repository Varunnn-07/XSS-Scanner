"""
Logging Module
Stores analysis results in a JSON file for persistence.
"""

import json
import os
from datetime import datetime, timezone

LOGS_FILE = os.path.join(os.path.dirname(__file__), 'data', 'logs.json')


def _ensure_file():
    """Create data directory and logs file if they don't exist."""
    os.makedirs(os.path.dirname(LOGS_FILE), exist_ok=True)
    if not os.path.exists(LOGS_FILE):
        with open(LOGS_FILE, 'w') as f:
            json.dump([], f)


def _read_logs():
    """Read all logs from the JSON file."""
    _ensure_file()
    with open(LOGS_FILE, 'r') as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []


def _write_logs(logs):
    """Write logs list to the JSON file."""
    _ensure_file()
    with open(LOGS_FILE, 'w') as f:
        json.dump(logs, f, indent=2, default=str)


def add_log(entry):
    """
    Append a log entry.

    Args:
        entry (dict): must contain 'input', 'status', 'attack_type'
    """
    logs = _read_logs()
    log_record = {
        'id': len(logs) + 1,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'input': entry.get('input', ''),
        'status': entry.get('status', 'unknown'),
        'attack_type': entry.get('attack_type', 'None'),
        'risk_level': entry.get('risk_level', 'none'),
        'matched_patterns': entry.get('matched_patterns', []),
        'sanitized_output': entry.get('sanitized_output', ''),
    }
    logs.append(log_record)
    _write_logs(logs)
    return log_record


def get_logs(limit=50):
    """Return the most recent logs, newest first."""
    logs = _read_logs()
    logs.reverse()
    return logs[:limit]


def get_stats():
    """Return aggregate statistics."""
    logs = _read_logs()
    total = len(logs)
    malicious = sum(1 for l in logs if l.get('status') == 'malicious')
    safe = total - malicious

    # Count by attack type
    attack_types = {}
    for l in logs:
        atype = l.get('attack_type', 'None')
        attack_types[atype] = attack_types.get(atype, 0) + 1

    # Count by risk level
    risk_levels = {}
    for l in logs:
        rlevel = l.get('risk_level', 'none')
        risk_levels[rlevel] = risk_levels.get(rlevel, 0) + 1

    return {
        'total_inputs': total,
        'total_safe': safe,
        'total_malicious': malicious,
        'attack_types': attack_types,
        'risk_levels': risk_levels,
    }


def clear_logs():
    """Clear all logs."""
    _write_logs([])
    return {'message': 'All logs cleared'}
