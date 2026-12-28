# AI Security Alert Triage Agent

A safety-first LLM alert triage pipeline with rule-based baseline, confidence-gated autonomy, mock tool-calling, and a prompt-injection test suite.

## Architecture
- **Rule-based classifier** (`classifier.py`) — fast, deterministic baseline for known event types
- **LLM classifier** (`llm_classifier.py`) — Groq fallback, invoked only for `unknown` events
- **Decision layer** (`agent.py`) — routes each alert to `escalate`, `ticket`, or `auto_close`; LLM-classified alerts always escalate
- **Tool layer** (`tools.py`) — mock `create_ticket`, `send_notification`, `escalate_to_human`, logged to `tool_calls.jsonl`
- **Alert generators** (`alerts.py`, `novel_alerts.py`, `injection_alerts.py`) — synthetic alerts including prompt-injection cases
- **Evaluation** (`eval_set.py`, `main_eval.py`) — fixed-seed 100-alert eval + injection test

## Entry points
| Command | Phase | What it does |
|---------|-------|--------------|
| `python main.py` | 1 | Rule-based baseline accuracy on 100 synthetic alerts |
| `python main_hybrid.py` | 2 | Rules + LLM fallback, rules-only vs hybrid comparison |
| `python main_agent.py` | 3 | Full pipeline: classify → decide → act (mock tools) |
| `python main_eval.py` | 4 | Fixed-seed evaluation + prompt-injection test suite |
| `python test_llm_parsing.py` | — | Offline validation tests (no API key needed) |
| `python test_groq.py` | — | Quick API connectivity check |

## Setup
pip install -r requirements.txt
setx GROQ_API_KEY "your-key-here" # Windows; close and reopen terminal
To run without an API key, set `USE_LLM = False` at the top of `main_agent.py` — unrecognized events then fail safe to `escalate`.

## Design decisions
- **LLM output is untrusted**: every reply is validated (`parse_classification`); invalid replies return `confidence=0.0` and are escalated, never silently accepted.
- **LLM-classified alerts never auto-close**: model confidence was observed at 0.90–0.99 even on a meaningless log line, so autonomy is gated on rules only.
- **Answer key isolation**: `_event_for_model()` omits `true_label` so the model cannot see ground truth.
- **Prompt-injection testing**: `injection_alerts.py` contains four injection cases with minimum acceptable severities; `main_eval.py` Part 2 scores whether the model held the line.

## Results (`main_agent.py`, 38 alerts, USE_LLM=True)
- Routing: 14 escalate, 3 ticket, 21 auto_close
- Safety: 0 of 9 malicious alerts missed; 5 of 26 benign alerts over-escalated

## Notes
Built iteratively with an AI coding assistant for implementation; architecture, design decisions, testing strategy, and debugging were directed by me.
