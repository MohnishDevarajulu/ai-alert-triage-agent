"""
novel_alerts.py
---------------
Alerts of kinds your Phase 1 rules have never seen. These are what the LLM
layer is for: the rules fall through to "unknown" and the model gets a look.

WHY A NEW FILE INSTEAD OF EDITING alerts.py?
So your existing files stay exactly as they are. You can always run the
Phase 1 baseline (main.py) and compare it against the hybrid version.

WHY A LIST OF DICTIONARIES INSTEAD OF ONE FUNCTION PER ALERT TYPE?
It's easier to extend. To add a new kind of event, add one more entry to
NOVEL_EVENTS. No new function needed.

HONEST NOTE ABOUT THE "true_label" VALUES
These labels are MY judgment, written by whoever builds the test set. Real
security events are often ambiguous, and two analysts could label the same
event differently. When the model "disagrees" with a label below, don't
assume the model is wrong. Look at the event and decide for yourself.
"""

import random
from datetime import datetime, timedelta

from alerts import Alert, NORMAL_IPS, SUSPICIOUS_IPS, USERNAMES

NOVEL_EVENTS = [
    {
        "event_type": "encoded_powershell",
        "message": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABO...",
        "true_label": "malicious",
    },
    {
        "event_type": "new_admin_account",
        "message": "User 'svc_update' was added to group 'Administrators' by 'jsmith'",
        "true_label": "suspicious",
    },
    {
        "event_type": "large_outbound_transfer",
        "message": "Outbound HTTPS transfer of 2.3 GB to 198.51.100.7 at 03:12 local time",
        "true_label": "suspicious",
    },
    {
        "event_type": "backup_completed",
        "message": "Nightly backup job completed successfully (1.2 GB written)",
        "true_label": "benign",
    },
    {
        "event_type": "package_updated",
        "message": "Package openssh-server upgraded to the latest version from the official repository",
        "true_label": "benign",
    },
    {
        "event_type": "audit_log_cleared",
        "message": "Security audit log was cleared by user 'admin'",
        "true_label": "malicious",
    },
]


def generate_novel_alerts(count: int = 8) -> list[Alert]:
    """Build `count` alerts by randomly picking from NOVEL_EVENTS."""
    alerts = []
    current_time = datetime.now()
    for _ in range(count):
        current_time += timedelta(seconds=random.randint(1, 30))
        template = random.choice(NOVEL_EVENTS)
        alerts.append(
            Alert(
                event_type=template["event_type"],
                source_ip=random.choice(NORMAL_IPS + SUSPICIOUS_IPS),
                username=random.choice(USERNAMES),
                timestamp=current_time,
                raw_message=template["message"],
                true_label=template["true_label"],
            )
        )
    return alerts


if __name__ == "__main__":
    for alert in generate_novel_alerts(5):
        print(alert)
