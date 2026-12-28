"""
main_agent.py
-------------
Phase 3 entry point:  python main_agent.py

Pipeline per alert: rules classify -> (model classifies if rules don't
recognize it) -> decide() -> act() calls a mock tool.

Set USE_LLM = False to run with no API calls at all. Unrecognized events then
fail safe: their confidence is low, so decide() escalates them to a human.
"""

from collections import Counter

from alerts import generate_alert_stream
from novel_alerts import generate_novel_alerts
from classifier import classify_alert
from agent import decide, act, template_summary
import tools

USE_LLM = True


def run(normal_count: int = 30, novel_count: int = 8):
    if USE_LLM:
        from llm_classifier import classify_with_llm, summarize_with_llm

    tools.reset_log()
    alerts = generate_alert_stream(normal_count) + generate_novel_alerts(novel_count)
    alerts.sort(key=lambda a: a.timestamp)
    print(f"Processing {len(alerts)} alerts (USE_LLM={USE_LLM})...\n")

    actions = Counter()
    missed_malicious = []     # real attacks that were NOT escalated
    escalated_benign = 0      # harmless alerts that WERE escalated

    for alert in alerts:
        classification = classify_alert(alert)
        source = "rules"
        if USE_LLM and classification.category == "unknown":
            classification = classify_with_llm(alert)
            source = "LLM"

        decision = decide(classification, source)

        if USE_LLM and decision.action != "auto_close":
            summary = summarize_with_llm(alert, classification)
        else:
            summary = template_summary(alert, classification)

        act(decision, alert, classification, summary)
        actions[decision.action] += 1

        if alert.true_label == "malicious" and decision.action != "escalate":
            missed_malicious.append((alert, decision))
        if alert.true_label == "benign" and decision.action == "escalate":
            escalated_benign += 1

    malicious_total = sum(a.true_label == "malicious" for a in alerts)
    benign_total = sum(a.true_label == "benign" for a in alerts)

    print("=== ROUTING ===")
    for name in ("escalate", "ticket", "auto_close"):
        print(f"{name:11}: {actions[name]}")

    print("\n=== SAFETY CHECK ===")
    print(f"Malicious alerts NOT escalated: {len(missed_malicious)} of {malicious_total}")
    for alert, decision in missed_malicious:
        print(f"  {alert.event_type}: {decision.action} ({decision.reason})")
    print(f"Benign alerts that WERE escalated (extra work for a human): "
          f"{escalated_benign} of {benign_total}")
    print("\nFull list of tool calls: tool_calls.jsonl")


if __name__ == "__main__":
    run()
