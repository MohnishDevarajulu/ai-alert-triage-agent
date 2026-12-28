"""
main.py
-------
This is the file you actually run: `python main.py`

It does three things, in order:
  1. Generate a batch of fake alerts (alerts.py)
  2. Classify each one (classifier.py)
  3. Compare our classification against the "true_label" answer key
     and print out how accurate we were

WHY MEASURE ACCURACY AT ALL?
Because "I built a classifier" means very little on its own. "I built
a classifier and measured it at 82% accuracy, and here's exactly which
cases it got wrong and why" is a real engineering result you can put in
a report and defend in an interview.
"""

from alerts import generate_alert_stream
from classifier import classify_alert


def map_severity_to_simple_label(severity: str) -> str:
    """
    Our true_label answer key only has 3 categories: benign, suspicious,
    malicious. But our classifier outputs 4 severities: low, medium,
    high, critical. This function translates between the two so we can
    compare them fairly.

    WHY DOES THIS MISMATCH EXIST AT ALL?
    On purpose! In the real world, your "ground truth" labels and your
    system's output categories often don't line up perfectly, and part
    of the engineering work is deciding how to map one onto the other.
    """
    if severity == "low":
        return "benign"
    if severity == "medium":
        return "suspicious"
    # "high" and "critical" both map to malicious for this simple version
    return "malicious"


def run():
    alerts = generate_alert_stream(count=100)

    correct = 0
    total = len(alerts)
    mistakes = []  # we'll keep a list of everything we got wrong, to review

    for alert in alerts:
        result = classify_alert(alert)
        predicted_label = map_severity_to_simple_label(result.severity)

        if predicted_label == alert.true_label:
            correct += 1
        else:
            mistakes.append((alert, result, predicted_label))

    accuracy = correct / total * 100

    print(f"\n=== RESULTS ===")
    print(f"Total alerts processed: {total}")
    print(f"Correct: {correct}")
    print(f"Accuracy: {accuracy:.1f}%\n")

    if mistakes:
        print(f"=== {len(mistakes)} MISTAKES (review these!) ===")
        for alert, result, predicted in mistakes:
            print(f"  Event: {alert.event_type:25} "
                  f"True: {alert.true_label:12} "
                  f"Predicted: {predicted:12} "
                  f"(raw severity={result.severity}, category={result.category})")


# This is the entry point - the code that actually runs when you type
# `python main.py` in your terminal.
if __name__ == "__main__":
    run()
