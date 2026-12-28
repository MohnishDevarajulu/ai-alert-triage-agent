"""
eval_set.py
-----------
Builds a FIXED batch of about 100 labeled alerts for evaluation.

WHY A SEPARATE FILE INSTEAD OF JUST CALLING generate_alert_stream(100)?
Two reasons:
  1. A fixed random seed means the same 100 alerts every time you run it.
     Without that, your accuracy number would wobble between runs for no
     reason other than luck, and you couldn't compare "before" and "after"
     a prompt change.
  2. This also controls the exact MIX of alert types (roughly how many
     attacks vs. benign vs. novel events), so "100 alerts" means something
     specific and repeatable, not "whatever randomness happened to give us".
"""

import random

from alerts import generate_alert_stream
from novel_alerts import generate_novel_alerts


def build_eval_alerts(seed: int = 42):
    """
    Returns a fixed list of about 100 alerts: 70 familiar (the kind the
    rules recognize) + 30 novel (the kind the rules don't).

    The seed is fixed on purpose. If you want a DIFFERENT fixed batch to
    check your results aren't a fluke, change the number - but then always
    report which seed you used, and ideally run more than one.
    """
    random.seed(seed)
    alerts = generate_alert_stream(70) + generate_novel_alerts(30)
    alerts.sort(key=lambda a: a.timestamp)
    return alerts
