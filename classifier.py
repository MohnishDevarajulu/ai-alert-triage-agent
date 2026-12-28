"""
classifier.py
-------------
Phase 1 classifier: NO AI here yet, on purpose. Just plain if/else logic
based on the event_type field. This is deliberately "dumb" so you can
see exactly how a baseline works before adding anything smarter on top
of it later.

WHY START DUMB?
If you jump straight to an AI-based classifier, you won't be able to
explain WHY it made a decision, and you won't have anything to compare
it against. A simple rules baseline gives you a measuring stick.
"""

from dataclasses import dataclass
from alerts import Alert  # importing the Alert shape from the other file


@dataclass
class Classification:
    """
    The output of classifying one alert. Separate from Alert itself,
    because Alert is "the raw event" and Classification is "our
    judgment about it" - keeping them separate mirrors how a real
    SIEM stores raw logs and detection results separately.
    """
    severity: str       # "low", "medium", "high", "critical"
    category: str       # short label like "brute_force", "benign", etc.
    confidence: float    # 0.0 to 1.0 - how sure are we?


def classify_alert(alert: Alert) -> Classification:
    """
    Plain rule-based logic. Notice this function takes ONE alert at a
    time and returns ONE classification - it doesn't know anything
    about the alerts before or after it. (A more advanced version could
    look at PATTERNS across multiple alerts, e.g. "5 failed logins from
    the same IP in 10 seconds" - that's actually closer to how your real
    SIEM lab worked. We'll get there in a later phase.)
    """

    if alert.event_type == "ssh_failed_login":
        return Classification(
            severity="high",
            category="possible_bruteforce",
            confidence=0.7,  # medium-high, but one failed login alone
                             # isn't 100% proof of an attack
        )

    if alert.event_type == "suspicious_file_upload":
        return Classification(
            severity="medium",
            category="suspicious_file",
            confidence=0.6,
        )

    if alert.event_type == "ssh_successful_login":
        return Classification(
            severity="low",
            category="benign_login",
            confidence=0.9,
        )

    if alert.event_type == "cron_job":
        return Classification(
            severity="low",
            category="benign_system_noise",
            confidence=0.95,
        )


    # This is our "I don't know what this is" fallback. A real system
    # WILL eventually see event types it's never seen before - this is
    # exactly the case where, later, we'll route to the AI model instead
    # of just guessing.
    return Classification(
        severity="medium",
        category="unknown",
        confidence=0.2,  # low confidence on purpose - we're basically guessing
    )


if __name__ == "__main__":
    # Quick manual test: generate a few alerts and classify them,
    # printing both the raw alert and our judgment side by side.
    from alerts import generate_alert_stream

    for alert in generate_alert_stream(10):
        result = classify_alert(alert)
        print(f"{alert.event_type:25} -> severity={result.severity:8} "
              f"category={result.category:20} confidence={result.confidence}")
