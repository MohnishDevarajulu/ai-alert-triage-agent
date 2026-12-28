"""
main_hybrid.py
--------------
Phase 2 entry point:  python main_hybrid.py

What it does:
  1. Builds a mixed stream: familiar alerts (rules know them) plus novel
     alerts (rules don't).
  2. Rules classify everything they recognize. Anything that falls through to
     "unknown" goes to the LLM instead.
  3. Compares two systems on the SAME alerts:
       - rules only      (your Phase 1 classifier)
       - hybrid          (rules + LLM for the unknowns)
  4. Prints plain-language summaries for a few of the non-benign alerts.

It's slow on purpose: a few seconds pass between model calls so we stay under
the free tier's rate limits.
"""

from dataclasses import dataclass

from alerts import Alert, generate_alert_stream
from classifier import Classification, classify_alert
from llm_classifier import classify_with_llm, summarize_with_llm
from main import map_severity_to_simple_label
from novel_alerts import generate_novel_alerts

# Keep the number of model calls small so a run takes about a minute.
MAX_SUMMARIES = 8

# Below this confidence we call an answer "shaky". It isn't used for any
# decision yet. We just count them, because Phase 3's escalation rule will
# need to decide what to do with answers like these.
LOW_CONFIDENCE = 0.6


@dataclass
class Outcome:
    """Everything we learned about one alert, kept together."""
    alert: Alert
    final: Classification   # the hybrid system's answer
    source: str             # "rules" or "LLM": who produced the answer
    rules_correct: bool
    hybrid_correct: bool


def run(normal_count: int = 30, novel_count: int = 8):
    alerts = generate_alert_stream(normal_count) + generate_novel_alerts(novel_count)
    alerts.sort(key=lambda a: a.timestamp)

    print(f"Processing {len(alerts)} alerts "
          f"({normal_count} familiar + {novel_count} novel)...\n")

    outcomes: list[Outcome] = []

    for number, alert in enumerate(alerts, start=1):
        rule_result = classify_alert(alert)
        rules_label = map_severity_to_simple_label(rule_result.severity)

        # The key decision: did the rules recognize this alert?
        if rule_result.category == "unknown":
            final = classify_with_llm(alert)
            source = "LLM"
            print(f"[{number}/{len(alerts)}] LLM classified {alert.event_type}: "
                  f"{final.severity}/{final.category} "
                  f"(confidence {final.confidence:.2f}) | truth: {alert.true_label}")
        else:
            final = rule_result
            source = "rules"

        hybrid_label = map_severity_to_simple_label(final.severity)
        outcomes.append(Outcome(
            alert=alert,
            final=final,
            source=source,
            rules_correct=(rules_label == alert.true_label),
            hybrid_correct=(hybrid_label == alert.true_label),
        ))

    # ---- Scoreboard ------------------------------------------------------
    total = len(outcomes)
    rules_score = sum(o.rules_correct for o in outcomes)
    hybrid_score = sum(o.hybrid_correct for o in outcomes)
    llm_outcomes = [o for o in outcomes if o.source == "LLM"]
    llm_score = sum(o.hybrid_correct for o in llm_outcomes)
    shaky = sum(o.final.confidence < LOW_CONFIDENCE for o in llm_outcomes)

    print("\n=== RESULTS ===")
    print(f"Rules only : {rules_score}/{total} correct ({rules_score / total * 100:.1f}%)")
    print(f"Hybrid     : {hybrid_score}/{total} correct ({hybrid_score / total * 100:.1f}%)")
    print(f"The LLM handled {len(llm_outcomes)} alerts the rules did not recognize "
          f"and got {llm_score} of them right.")
    print(f"{shaky} of the LLM's answers had confidence below {LOW_CONFIDENCE}.")

    # ---- Mistakes --------------------------------------------------------
    mistakes = [o for o in outcomes if not o.hybrid_correct]
    if mistakes:
        print(f"\n=== {len(mistakes)} HYBRID MISTAKES (read these closely) ===")
        for o in mistakes:
            print(f"  {o.alert.event_type:24} truth={o.alert.true_label:10} "
                  f"answer={o.final.severity}/{o.final.category} "
                  f"conf={o.final.confidence:.2f} (from {o.source})")
            print(f"    log line: {o.alert.raw_message}")

    # ---- Plain-language summaries ---------------------------------------
    # Summarize non-benign alerts, with the LLM-classified ones first because
    # those are the interesting ones. (sorted() is stable, and False sorts
    # before True, so "source != LLM" == False puts the LLM ones at the front.)
    non_benign = [o for o in outcomes if o.final.severity != "low"]
    to_summarize = sorted(non_benign, key=lambda o: o.source != "LLM")[:MAX_SUMMARIES]

    if to_summarize:
        print(f"\n=== SAMPLE INCIDENT SUMMARIES ({len(to_summarize)}) ===")
        for o in to_summarize:
            summary = summarize_with_llm(o.alert, o.final)
            print(f"\n[{o.final.severity.upper()} | {o.final.category}] {o.alert.event_type}")
            print(f"  {summary}")


if __name__ == "__main__":
    run()
