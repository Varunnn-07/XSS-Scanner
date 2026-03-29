"""
XSS Sanitization Module
Uses bleach to clean and escape user input.
"""

import html
import re
import bleach

# Allowed tags for sanitized output (very restrictive)
ALLOWED_TAGS = ['b', 'i', 'u', 'em', 'strong', 'p', 'br']
ALLOWED_ATTRIBUTES = {}


def sanitize_input(text):
    """
    Sanitize user input by:
    1. Removing dangerous HTML tags and attributes via bleach
    2. Escaping remaining special characters

    Returns:
        dict with:
            - sanitized_text (str): cleaned output
            - changes_made (list[str]): list of sanitization actions taken
    """
    changes = []
    original = text

    # Step 1: Strip dangerous tags/attributes with bleach
    cleaned = bleach.clean(
        text,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        strip=True,
    )

    if cleaned != text:
        changes.append('Stripped dangerous HTML tags and attributes')

    # Step 2: Remove javascript: URIs that may survive
    js_pattern = re.compile(r'javascript\s*:', re.IGNORECASE)
    if js_pattern.search(cleaned):
        cleaned = js_pattern.sub('', cleaned)
        changes.append('Removed javascript: URI scheme')

    # Step 3: Remove event handler attributes (extra safety)
    event_pattern = re.compile(r'\s*on\w+\s*=\s*["\']?[^"\']*["\']?', re.IGNORECASE)
    if event_pattern.search(cleaned):
        cleaned = event_pattern.sub('', cleaned)
        changes.append('Removed inline event handlers')

    # Step 4: Escape any remaining HTML entities for safe display
    safe_output = html.escape(cleaned)
    if safe_output != cleaned:
        changes.append('Escaped remaining HTML entities')

    if not changes:
        changes.append('No changes needed — input is safe')

    return {
        'sanitized_text': safe_output,
        'changes_made': changes,
    }
