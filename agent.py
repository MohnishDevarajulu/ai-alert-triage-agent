"""
agent.py
--------
The escalation rule (decide) and the routing step (act).

THE DESIGN IDEA
How much freedom the agent gets depends on how bad a wrong decision would be.
The worst autonomous mistake is auto-closing a real attack, because then
nobody ever looks at it. So auto-closing has the strictest requirements, and
anything uncertain goes to a human.

WHY THE MODEL'S CONFIDENCE ISN'T TRUSTED ON ITS OWN
In Phase 2 the model reported 0.90-0.99 confidence on everything, including a
log line that just said "test". So alerts the model classified always go to a
human. The model helps by classifying and summarizing; it doesn't get to
decide to close or ticket anything.
"""

from dataclasses import dataclass

import tools
from alerts import Alert
from classifier import Classification

MIN_CONFIDENCE_TO_ACT = 0.6      # below this, a human looks at it
MIN_CONFIDENCE_TO_CLOSE = 0.8    # auto-closing needs a higher bar


@dataclass
class Decision:
    action: str   # "escalate", "ticket", or "auto_close"
    reason: str


def decide(classification: Classification, source: str) -> Decision:
    """
    Pick what to do with one classified alert. Rules are checked in order and
    the first match wins, so the cautious rules come first.
    """
    if source == "LLM":
        return Decision("escalate", "the rules did not recognize this event type")
    if classification.category == "unknown":
        return Decision("escalate", "event type is unknown")
    if classification.confidence < MIN_CONFIDENCE_TO_ACT:
        return Decision("escalate", f"confidence {classification.confidence:.2f} is below {MIN_CONFIDENCE_TO_ACT}")
    if classification.severity in ("high", "critical"):
        return Decision("escalate", f"{classification.severity} severity needs a human decision")
    if classification.severity == "medium":
        return Decision("ticket", "medium severity, recognized event, adequate confidence")
    if classification.confidence >= MIN_CONFIDENCE_TO_CLOSE:
        return Decision("auto_close", "low severity, recognized event, high confidence")
    return Decision("ticket", "low severity, but confidence is below the auto-close bar")


def template_summary(alert: Alert, classification: Classification) -> str:
    """A plain fallback summary for when we aren't calling the model."""
    return (f"{classification.severity.upper()} {classification.category} event "
            f"({alert.event_type}) for user {alert.username} from {alert.source_ip}.")


def act(decision: Decision, alert: Alert, classification: Classification, summary: str):
    """Carry out the decision by calling the right mock tool(s)."""
    title = f"[{classification.severity.upper()}] {alert.event_type} for {alert.username}"
    description = f"{summary}\n\nLog line: {alert.raw_message}"

    if decision.action == "escalate":
        tools.escalate_to_human(title, description, decision.reason)
    elif decision.action == "ticket":
        ticket = tools.create_ticket(title, description, priority="normal")
        tools.send_notification("it-support", f"New ticket {ticket['ticket_id']}: {title}")
    else:  # auto_close: keep an audit trail but don't bother anyone
        tools.create_ticket(title, description, priority="none", status="auto-closed")
