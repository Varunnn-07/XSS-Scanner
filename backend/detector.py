"""
XSS Detection Module
Rule-based detection of common XSS attack patterns.
"""

import re

# ── XSS Pattern Definitions ──────────────────────────────────────────────────

SCRIPT_PATTERNS = [
    re.compile(r'<\s*script', re.IGNORECASE),
    re.compile(r'</\s*script', re.IGNORECASE),
    re.compile(r'javascript\s*:', re.IGNORECASE),
    re.compile(r'vbscript\s*:', re.IGNORECASE),
    re.compile(r'data\s*:\s*text/html', re.IGNORECASE),
]

EVENT_HANDLER_PATTERNS = [
    re.compile(r'\bon\w+\s*=', re.IGNORECASE),  # onerror=, onclick=, onload=, etc.
]

HTML_INJECTION_PATTERNS = [
    re.compile(r'<\s*img\b', re.IGNORECASE),
    re.compile(r'<\s*iframe\b', re.IGNORECASE),
    re.compile(r'<\s*embed\b', re.IGNORECASE),
    re.compile(r'<\s*object\b', re.IGNORECASE),
    re.compile(r'<\s*svg\b', re.IGNORECASE),
    re.compile(r'<\s*math\b', re.IGNORECASE),
    re.compile(r'<\s*body\b', re.IGNORECASE),
    re.compile(r'<\s*link\b', re.IGNORECASE),
    re.compile(r'<\s*meta\b', re.IGNORECASE),
    re.compile(r'<\s*form\b', re.IGNORECASE),
    re.compile(r'<\s*input\b', re.IGNORECASE),
    re.compile(r'<\s*button\b', re.IGNORECASE),
]

ENCODING_EVASION_PATTERNS = [
    re.compile(r'&#\d+;', re.IGNORECASE),          # HTML numeric entities
    re.compile(r'&#x[0-9a-f]+;', re.IGNORECASE),   # HTML hex entities
    re.compile(r'\\u[0-9a-f]{4}', re.IGNORECASE),  # Unicode escapes
    re.compile(r'%3C|%3E|%22|%27', re.IGNORECASE),  # URL-encoded < > " '
]

DANGEROUS_FUNCTIONS = [
    re.compile(r'\beval\s*\(', re.IGNORECASE),
    re.compile(r'\balert\s*\(', re.IGNORECASE),
    re.compile(r'\bprompt\s*\(', re.IGNORECASE),
    re.compile(r'\bconfirm\s*\(', re.IGNORECASE),
    re.compile(r'\bdocument\s*\.', re.IGNORECASE),
    re.compile(r'\bwindow\s*\.', re.IGNORECASE),
    re.compile(r'\blocation\s*\.', re.IGNORECASE),
    re.compile(r'\.innerHTML\b', re.IGNORECASE),
    re.compile(r'\.outerHTML\b', re.IGNORECASE),
    re.compile(r'\.cookie\b', re.IGNORECASE),
]


def _match_patterns(text, patterns):
    """Return list of matched pattern strings."""
    matches = []
    for pattern in patterns:
        found = pattern.search(text)
        if found:
            matches.append(found.group())
    return matches


def detect_xss(text):
    """
    Analyze text for XSS patterns.

    Returns:
        dict with keys:
            - is_malicious (bool)
            - attack_type (str)
            - matched_patterns (list[str])
            - risk_level (str): low / medium / high / critical
    """
    all_matches = []
    categories_hit = set()

    # Check each category
    script_matches = _match_patterns(text, SCRIPT_PATTERNS)
    if script_matches:
        categories_hit.add('script_injection')
        all_matches.extend(script_matches)

    event_matches = _match_patterns(text, EVENT_HANDLER_PATTERNS)
    if event_matches:
        categories_hit.add('event_handler')
        all_matches.extend(event_matches)

    html_matches = _match_patterns(text, HTML_INJECTION_PATTERNS)
    if html_matches:
        categories_hit.add('html_injection')
        all_matches.extend(html_matches)

    encoding_matches = _match_patterns(text, ENCODING_EVASION_PATTERNS)
    if encoding_matches:
        categories_hit.add('encoding_evasion')
        all_matches.extend(encoding_matches)

    func_matches = _match_patterns(text, DANGEROUS_FUNCTIONS)
    if func_matches:
        categories_hit.add('dangerous_function')
        all_matches.extend(func_matches)

    is_malicious = len(all_matches) > 0

    # ── Classify attack type ─────────────────────────────────────────────
    attack_type = _classify_attack(categories_hit)

    # ── Risk level ───────────────────────────────────────────────────────
    risk_level = _assess_risk(categories_hit, len(all_matches))

    return {
        'is_malicious': is_malicious,
        'attack_type': attack_type,
        'matched_patterns': all_matches,
        'risk_level': risk_level,
    }


def _classify_attack(categories):
    """Simple classification based on matched categories."""
    if not categories:
        return 'None'

    if 'event_handler' in categories or 'dangerous_function' in categories:
        return 'DOM-based XSS'
    if 'script_injection' in categories:
        return 'Reflected XSS'
    if 'html_injection' in categories:
        return 'Stored XSS'
    if 'encoding_evasion' in categories:
        return 'Obfuscated XSS'

    return 'Generic XSS'


def _assess_risk(categories, match_count):
    """Determine risk level based on number & type of matches."""
    if not categories:
        return 'none'
    if 'script_injection' in categories or match_count >= 4:
        return 'critical'
    if 'event_handler' in categories or 'dangerous_function' in categories:
        return 'high'
    if match_count >= 2:
        return 'medium'
    return 'low'
