"""
tools.py
--------
Mock tools the agent can call. They don't talk to a real ticketing system.
Each call just appends one line to tool_calls.jsonl so you can see exactly
what the agent "did".

Note that the tools take plain strings, not Alert objects. Real ticketing and
chat APIs take plain fields too, and keeping the tools simple means you could
swap in a real one later without touching the rest of the code.
"""

import json
from datetime import datetime

LOG_FILE = "tool_calls.jsonl"
_ticket_counter = 0


def reset_log():
    """Start each run with an empty log and ticket numbering from 1."""
    global _ticket_counter
    _ticket_counter = 0
    open(LOG_FILE, "w").close()


def _record(entry: dict) -> dict:
    entry["logged_at"] = datetime.now().isoformat(timespec="seconds")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return entry


def create_ticket(title: str, description: str, priority: str, status: str = "open") -> dict:
    global _ticket_counter
    _ticket_counter += 1
    return _record({
        "tool": "create_ticket",
        "ticket_id": f"TCK-{_ticket_counter:04d}",
        "title": title,
        "description": description,
        "priority": priority,
        "status": status,
    })


def send_notification(channel: str, message: str) -> dict:
    return _record({"tool": "send_notification", "channel": channel, "message": message})


def escalate_to_human(title: str, description: str, reason: str) -> dict:
    return _record({
        "tool": "escalate_to_human",
        "title": title,
        "description": description,
        "reason": reason,
        "status": "waiting_for_human",
    })
