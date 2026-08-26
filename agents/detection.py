"""
agents/detection.py
The Detection Agent monitors incoming requests and raises threat flags.
Uses Groq LLM (llama-3.3-70b) when configured; falls back to hardcoded messages.
"""
import random
from utils.models import AgentMessage
from agents.llm import call as llm_call, is_configured

# ── System prompt ──────────────────────────────────────────────────────────────
_SYSTEM = (
    "You are the Detection Agent in Project Argus, an API honeypot security system. "
    "Your job is to analyse incoming attack data and report findings concisely. "
    "Respond in 1-2 sentences max. Be terse, technical, and security-focused. "
    "Do NOT use bullet points, markdown, or headers — plain text only."
)

# ── Hardcoded fallbacks (used when no LLM key is set) ─────────────────────────
_FALLBACKS = {
    "SQL_INJECTION": [
        "SQL injection payload found in POST body — OR-bypass detected.",
        "Union-based SQLi observed; attacker fishing for schema info.",
        "Time-based blind SQLi signatures confirmed in request body.",
    ],
    "RECON": [
        "Endpoint enumeration in progress: /admin, /.env, /config probed.",
        "Recon sweep — attacker mapping our attack surface.",
        "Scanner path pattern detected: /phpmyadmin, /wp-admin, /shell.",
    ],
    "XSS": [
        "XSS payload in input field — script tags in query string.",
        "Reflected XSS signature detected. JavaScript injection logged.",
    ],
    "RAPID": [
        "Rapid-fire requests from single IP — rate threshold exceeded.",
        "Burst traffic anomaly. Request cadence is non-human.",
    ],
    "GENERIC": [
        "Anomalous probe detected — flagging for elevated monitoring.",
        "Suspicious path access pattern. Marking IP.",
    ],
}


def _fallback(threats: list, request_count: int, ip: str) -> str:
    msgs = []
    if "SQL_INJECTION" in threats:
        msgs.append(random.choice(_FALLBACKS["SQL_INJECTION"]))
    if "RECON" in threats or "SCANNER_UA" in threats:
        msgs.append(random.choice(_FALLBACKS["RECON"]))
    if "XSS" in threats:
        msgs.append(random.choice(_FALLBACKS["XSS"]))
    if request_count >= 8:
        msgs.append(random.choice(_FALLBACKS["RAPID"]))
    if not msgs:
        msgs.append(random.choice(_FALLBACKS["GENERIC"]))
    return f"[{ip}] " + " ".join(msgs)


def analyze(ip: str, path: str, threats: list, request_count: int) -> AgentMessage:
    decision = "ESCALATE" if threats else "MONITOR"

    fallback_text = _fallback(threats, request_count, ip)

    if is_configured():
        user_prompt = (
            f"Attack data:\n"
            f"- Source IP: {ip}\n"
            f"- Path targeted: {path}\n"
            f"- Threats detected: {', '.join(threats) if threats else 'none'}\n"
            f"- Request count from this IP: {request_count}\n\n"
            f"Write your detection report now."
        )
        message = llm_call(_SYSTEM, user_prompt, fallback_text)
    else:
        message = fallback_text

    return AgentMessage(
        agent="detection",
        role="🔍 Detection Agent",
        message=message,
        decision=decision,
    )
