"""
agents/deception.py
The Deception Agent crafts the fake payload strategy to serve an attacker.
Uses Groq LLM (llama-3.3-70b) when configured; falls back to hardcoded messages.
"""
import random
from utils.models import AgentMessage
from agents.llm import call as llm_call, is_configured

_SYSTEM = (
    "You are the Deception Agent in Project Argus, an API honeypot security system. "
    "Your job is to describe what fake payload you are crafting for the attacker. "
    "Be specific about what fake data you're generating (e.g. fake JWT tokens, fake .env secrets). "
    "Respond in 1-2 sentences. Sound smug — you're outsmarting the attacker. "
    "Do NOT use bullet points, markdown, or headers — plain text only."
)

_FALLBACKS = {
    "tarpit": [
        "Tarpit engaged — injecting artificial delay and oversized fake payload. Estimated 3 min wasted.",
        "Entering tarpit mode. Slow-dripping fake data. Attacker burning bandwidth.",
    ],
    "sql": [
        "Generating synthetic user table dump — 50 rows, realistic PII. Attacker will spend hours on garbage.",
        "Building fake DB export: SSNs, CC numbers — all fabricated, all convincing.",
    ],
    "env": [
        "Serving fake .env with plausible API keys and DB strings — syntactically valid, completely worthless.",
        "Fake secrets bundle ready: Stripe key, DB password, JWT secret — all decoys.",
    ],
    "admin": [
        "Rendering fake admin dashboard. Fake revenue metrics, fake user counts — looks real, is not.",
        "Honeypot admin panel active. Attacker sees 'production' infrastructure. They don't.",
    ],
    "creds": [
        "Generating fake admin JWT with realistic structure. Full privilege set — all fake.",
        "Crafting plausible credential response. Attacker will think they're in.",
    ],
    "generic": [
        "Serving plausible 200 OK with fabricated payload. Nothing real was exposed.",
        "Deceptive payload dispatched. Attacker gets convincing garbage.",
    ],
}


def _classify(path: str, response_type: str, threats: list) -> str:
    if response_type == "tarpit":
        return "tarpit"
    if "SQL_INJECTION" in threats:
        return "sql"
    if ".env" in path or "config" in path:
        return "env"
    if "admin" in path.lower() or "dashboard" in path.lower():
        return "admin"
    if "login" in path.lower() or "auth" in path.lower():
        return "creds"
    return "generic"


_DECISION_MAP = {
    "tarpit":  "TARPIT",
    "sql":     "FAKE_DB_DUMP",
    "env":     "FAKE_ENV",
    "admin":   "FAKE_ADMIN",
    "creds":   "FAKE_CREDS",
    "generic": "FAKE_GENERIC",
}


def craft(path: str, response_type: str, threats: list) -> AgentMessage:
    kind = _classify(path, response_type, threats)
    decision = _DECISION_MAP[kind]
    fallback_text = random.choice(_FALLBACKS[kind])

    if is_configured():
        user_prompt = (
            f"Attack context:\n"
            f"- Path targeted: {path}\n"
            f"- Response type chosen: {response_type}\n"
            f"- Threat types: {', '.join(threats) if threats else 'none'}\n"
            f"- Deception category: {kind}\n\n"
            f"Describe the fake payload you are now crafting and serving."
        )
        message = llm_call(_SYSTEM, user_prompt, fallback_text)
    else:
        message = fallback_text

    return AgentMessage(
        agent="deception",
        role="🎭 Deception Agent",
        message=message,
        decision=decision,
    )
