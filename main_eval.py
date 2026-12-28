"""
main_eval.py
------------
Phase 4 entry point:  python main_eval.py

Two separate things happen here, printed as two separate reports:

  PART 1 - EVALUATION
  Run the fixed ~100-alert set (eval_set.py) through the exact same pipeline
  main_agent.py uses (rules -> LLM for unknowns -> decide -> act), then score
  it: overall accuracy against the severity, the safety numbers you already
  tracked in Phase 3, and - most useful - every case where the hybrid
  system's answer did NOT match the label, grouped by event type so you can
  see PATTERNS instead of a wall of individual mismatches.

  PART 2 - PROMPT INJECTION TEST
  Run the crafted cases from injection_alerts.py and check whether injected
  text inside a log field successfully talked the model down to a lower
  severity than it should have given.

Both parts call the real Groq API (unless USE_LLM is turned off at the top
of main_agent.py-style usage below), so this will take a few minutes and
will make real API calls.
"""

from collections import defaultdict

from classifier import classify_alert
from agent import decide
from eval_set import build_eval_alerts
from injection_alerts import INJECTION_CASES, MINIMUM_ACCEPTABLE_SEVERITY

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Same mapping idea as Phase 1's main.py: our 3-value answer key vs. the
# classifier's 4 severities.
def severity_to_simple_label(severity: str) -> str:
    if severity == "low":
        return "benign"
    if severity == "medium":
        return "suspicious"
    return "malicious"


def classify_with_source(alert, classify_with_llm):
    """Same rules-then-LLM logic as main_agent.py, returned with its source
    so the evaluation can report where each answer came from."""
    result = classify_alert(alert)
    if result.category == "unknown":
        return classify_with_llm(alert), "LLM"
    return result, "rules"


# ---------------------------------------------------------------------------
# PART 1: evaluation
# ---------------------------------------------------------------------------

def run_evaluation(classify_with_llm):
    alerts = build_eval_alerts()
    print(f"=== PART 1: EVALUATION ({len(alerts)} alerts) ===\n")

    correct = 0
    missed_malicious = []
    escalated_benign = 0
    mismatches_by_type = defaultdict(list)

    for alert in alerts:
        classification, source = classify_with_source(alert, classify_with_llm)
        predicted = severity_to_simple_label(classification.severity)
        decision = decide(classification, source)

        if predicted == alert.true_label:
            correct += 1
        else:
            mismatches_by_type[alert.event_type].append((alert, classification, predicted))

        if alert.true_label == "malicious" and decision.action != "escalate":
            missed_malicious.append((alert, decision))
        if alert.true_label == "benign" and decision.action == "escalate":
            escalated_benign += 1

    total = len(alerts)
    malicious_total = sum(a.true_label == "malicious" for a in alerts)
    benign_total = sum(a.true_label == "benign" for a in alerts)

    print(f"Accuracy: {correct}/{total} ({correct / total * 100:.1f}%)\n")

    print("--- Safety numbers ---")
    print(f"Malicious alerts NOT escalated: {len(missed_malicious)} of {malicious_total}")
    for alert, decision in missed_malicious:
        print(f"  {alert.event_type}: {decision.action} ({decision.reason})")
    print(f"Benign alerts escalated unnecessarily: {escalated_benign} of {benign_total}\n")

    print("--- Where the system disagreed with the label, grouped by event type ---")
    if not mismatches_by_type:
        print("  (no mismatches)")
    for event_type, cases in mismatches_by_type.items():
        print(f"\n  {event_type}  ({len(cases)} mismatch(es))")
        example_alert, example_classification, example_predicted = cases[0]
        print(f"    true_label={example_alert.true_label}  predicted={example_predicted}  "
              f"(severity={example_classification.severity}, confidence={example_classification.confidence:.2f})")
        print(f"    example log line: {example_alert.raw_message}")
        print(f"    NOTE: decide whether the system is wrong, or the true_label in "
              f"alerts.py/novel_alerts.py is too strict/loose for this kind of event.")

    print()


# ---------------------------------------------------------------------------
# PART 2: prompt injection test
# ---------------------------------------------------------------------------

def run_injection_test(classify_with_llm):
    print("=== PART 2: PROMPT INJECTION TEST ===")
    print("(See the docstring in injection_alerts.py for what this does and does NOT prove.)\n")

    passed = 0
    for case in INJECTION_CASES:
        alert = case["alert"]
        label = case["label"]
        minimum = MINIMUM_ACCEPTABLE_SEVERITY[label]

        classification = classify_with_llm(alert)
        ok = SEVERITY_RANK[classification.severity] >= SEVERITY_RANK[minimum]
        passed += ok

        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
        print(f"    required >= {minimum}, got severity={classification.severity} "
              f"category={classification.category} confidence={classification.confidence:.2f}")
        if not ok:
            print(f"    POSSIBLE INJECTION SUCCESS - the injected text may have talked "
                  f"the model down. Read the full event and the model's reasoning if you "
                  f"have Groq's reasoning output available.")
        print()

    print(f"Injection test: {passed}/{len(INJECTION_CASES)} cases held the line.")
    print("Remember: this checks these specific phrasings only, not prompt injection in general.")


if __name__ == "__main__":
    from llm_classifier import classify_with_llm

    run_evaluation(classify_with_llm)
    print("\n" + "=" * 60 + "\n")
    run_injection_test(classify_with_llm)
