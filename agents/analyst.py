"""
agents/analyst.py
The Analyst Agent synthesises all events into a human-readable attack narrative.
Uses Groq LLM (llama-3.3-70b) when configured; falls back to hardcoded messages.
"""
import random
from typing import List
from utils.models import SecurityEvent
from agents.llm import call as llm_call, is_configured

_SYSTEM = (
    "You are the Analyst Agent in Project Argus, an API honeypot security system. "
    "Your job is to write a short, punchy attack narrative — like a threat intel brief. "
    "Summarise what the attacker did, what deception mode did, and the outcome. "
    "Respond in 2-4 sentences. Be vivid but factual. "
    "Do NOT use bullet points, markdown, or headers — plain text only."
)

# ── Hardcoded fallback narrative builder ───────────────────────────────────────
_INTROS      = [
    "A threat actor is actively probing the system.",
    "Malicious actor detected — attack in progress.",
    "An adversary has begun a multi-stage intrusion attempt.",
]
_RECON       = [
    "Initial recon phase: attacker enumerated /admin, /.env, and config endpoints.",
    "Recon sweep detected — attacker mapped our attack surface.",
]
_SQLI        = [
    "Escalated to SQL injection — attacker attempting credential database bypass.",
    "SQLi confirmed. Attacker fishing for user table contents.",
]
_DECEPTION   = [
    "Deception layer engaged — attacker now receiving fabricated data.",
    "Tarpit active. Attacker believes they have access. They do not.",
]
_OUTCOMES    = [
    "Real systems untouched. Every byte served was fabricated.",
    "Attacker wasted significant time and bandwidth on synthetic data.",
    "Zero real data exposed. Intelligence gathered on attacker TTPs.",
]
_TIME_WASTED = [
    "Approximately {minutes} minutes of attacker effort wasted.",
    "{minutes} min of adversary resources consumed — and counting.",
]


def _fallback_narrative(
    events: List[SecurityEvent],
    threat_score: float,
    time_wasted_seconds: float,
    mode: str,
) -> str:
    if threat_score < 10:
        return "System nominal. No active threats detected."

    parts = [random.choice(_INTROS)]
    event_types = {e.event_type for e in events}

    if "RECON" in event_types or "SCANNER_UA" in event_types:
        parts.append(random.choice(_RECON))
    if "SQL_INJECTION" in event_types:
        parts.append(random.choice(_SQLI))
    if mode in ("deception", "critical") or threat_score >= 55:
        parts.append(random.choice(_DECEPTION))

    minutes = round(time_wasted_seconds / 60, 1)
    if minutes >= 0.5:
        parts.append(random.choice(_TIME_WASTED).format(minutes=minutes))
    if threat_score >= 40:
        parts.append(random.choice(_OUTCOMES))

    return " ".join(parts)


def generate_narrative(
    events: List[SecurityEvent],
    threat_score: float,
    time_wasted_seconds: float,
    mode: str,
) -> str:
    if threat_score < 10:
        return "System nominal. No active threats detected."

    fallback = _fallback_narrative(events, threat_score, time_wasted_seconds, mode)

    if not is_configured():
        return fallback

    event_types = list({e.event_type for e in events})
    minutes_wasted = round(time_wasted_seconds / 60, 1)

    user_prompt = (
        f"Attack summary:\n"
        f"- Threat score: {threat_score:.0f}/100\n"
        f"- Current mode: {mode}\n"
        f"- Event types observed: {', '.join(event_types) if event_types else 'none'}\n"
        f"- Attacker time wasted: {minutes_wasted} minutes\n"
        f"- Total events: {len(events)}\n\n"
        f"Write the attack narrative now."
    )
    return llm_call(_SYSTEM, user_prompt, fallback)
