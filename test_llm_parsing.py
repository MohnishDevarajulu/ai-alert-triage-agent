"""
test_llm_parsing.py
-------------------
Offline checks (no API key, no internet) for the validation logic in
llm_classifier.py.  Run:  python test_llm_parsing.py

This is the part of the project where bad model output gets caught, so it's
worth having tests for. Each check feeds in a reply the model might
plausibly produce and confirms we either accept it correctly or reject it.
"""

import json

from llm_classifier import parse_classification


def expect_rejected(text, label):
    try:
        parse_classification(text)
    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
        print(f"PASS  rejected: {label}")
    else:
        raise AssertionError(f"should have rejected: {label}")


# ---- Good replies ----
ok = parse_classification('{"severity": "high", "category": "suspicious_command", "confidence": 0.85}')
assert (ok.severity, ok.category, ok.confidence) == ("high", "suspicious_command", 0.85)
print("PASS  accepted a normal reply")

ok = parse_classification('{"severity": "HIGH", "category": "Brute_Force", "confidence": "0.9"}')
assert (ok.severity, ok.category, ok.confidence) == ("high", "brute_force", 0.9)
print("PASS  normalized upper-case values and a string confidence")

ok = parse_classification('{"severity": "low", "category": "made_up_category", "confidence": 0.7}')
assert ok.category == "other"
print("PASS  unknown category downgraded to 'other'")

ok = parse_classification('{"severity": "low", "category": "benign", "confidence": 7}')
assert ok.confidence == 1.0
ok = parse_classification('{"severity": "low", "category": "benign", "confidence": -2}')
assert ok.confidence == 0.0
print("PASS  out-of-range confidence clamped to 0.0-1.0")

# ---- Bad replies ----
expect_rejected("I think this is probably malicious.", "plain text, not JSON")
expect_rejected('{"severity": "high"}', "missing confidence")
expect_rejected('{"severity": "catastrophic", "category": "benign", "confidence": 0.9}', "invalid severity word")
expect_rejected('{"severity": "low", "category": "benign", "confidence": "very sure"}', "non-numeric confidence")
expect_rejected("", "empty reply")
expect_rejected('["high", "benign", 0.9]', "JSON list instead of an object")

print("\nAll validation checks passed.")
