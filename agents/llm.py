"""
agents/llm.py
Shared Groq LLM client for all Argus agents.
Model: llama-3.3-70b-versatile (free, ~200 tok/s)
"""
import os
import requests

# ── API key from environment ─────────────────────────────────────────────────
GROQ_API_KEY    = os.environ.get("GROQ_API_KEY", "")
GROQ_URL        = "https://api.groq.com/openai/v1/chat/completions"
MODEL           = "llama-3.3-70b-versatile"
MAX_TOKENS      = 120
TEMPERATURE     = 0.75

# ── Last error (exposed so dashboard/logs can show it) ────────────────────────
last_error: str = ""


def is_configured() -> bool:
    return bool(GROQ_API_KEY)


def call(system_prompt: str, user_prompt: str, fallback: str) -> str:
    """
    Call Groq. Returns model reply as plain string.
    On failure, sets last_error and returns fallback.
    """
    global last_error
    if not GROQ_API_KEY:
        last_error = "No API key configured"
        return fallback
    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json",
    }
    payload = {
        "model":       MODEL,
        "max_tokens":  MAX_TOKENS,
        "temperature": TEMPERATURE,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": user_prompt},
        ],
    }
    try:
        r = requests.post(GROQ_URL, headers=headers, json=payload, timeout=8)
        r.raise_for_status()
        last_error = ""
        return r.json()["choices"][0]["message"]["content"].strip()
    except requests.exceptions.HTTPError as e:
        last_error = f"HTTP {r.status_code}: {r.text[:200]}"
        return fallback
    except Exception as e:
        last_error = str(e)
        return fallback
