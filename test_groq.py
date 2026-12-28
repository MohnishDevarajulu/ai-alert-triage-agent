"""
test_groq.py
------------
Run this FIRST:  python test_groq.py

It checks the three things that most often go wrong, one at a time:
  1. Is the groq library installed?
  2. Is your API key visible to Python?
  3. Does the model name we chose still work?
"""

import os

try:
    from groq import Groq
except ImportError:
    raise SystemExit("The groq library isn't installed. Run:  pip install groq")

from llm_classifier import MODEL

if not os.environ.get("GROQ_API_KEY"):
    raise SystemExit(
        "GROQ_API_KEY isn't set.\n"
        'Run:  setx GROQ_API_KEY "your-key-here"\n'
        "then CLOSE and REOPEN your terminal and try again."
    )

client = Groq()
response = client.chat.completions.create(
    model=MODEL,
    messages=[{"role": "user", "content": "Reply with the single word: ready"}],
    max_tokens=500,
)
print(f"Model '{MODEL}' replied:", response.choices[0].message.content)
print("Setup works. You can run main_hybrid.py now.")
