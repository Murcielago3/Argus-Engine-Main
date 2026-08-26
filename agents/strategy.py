"""
agents/strategy.py
The Strategy Agent decides the overall defensive posture.
Uses Groq LLM (llama-3.3-70b) when configured; falls back to hardcoded messages.
"""
import random
from utils.models import AgentMessage
from agents.llm import call as llm_call, is_configured

_SYSTEM = (
    "You are the Strategy Agent in Project Argus, an API honeypot security system. "
    "Your role is to recommend the defensive posture based on live threat data. "
    "Respond in 1-2 sentences. Be decisive and direct — like a SOC commander. "
    "Do NOT use bullet points, markdown, or headers — plain text only."
)

_FALLBACKS = {
    "normal":    [
        "Threat level low. Maintaining standard operations. Continue passive logging.",
        "No active threat. All systems nominal — watchful waiting.",
    ],
    "elevated":  [
        "Score crossing 25 — switching to elevated posture. Feeding attacker breadcrumbs.",
        "Elevating alert status. Activating honeypot endpoints and enhanced logging.",
    ],
    "deception": [
        "Score > 55. Initiating DECEPTION MODE — attacker now receives fabricated data.",
        "Deploying full deception layer. Fake credentials and fake DB dump ready to serve.",
        "All traffic from this IP routed to tarpit. They won't know the difference.",
    ],
    "critical":  [
        "CRITICAL threshold breached. Maximising tarpit delay and fake exfil payload.",
        "Full engagement. Attacker believes they have root. They are downloading garbage.",
        "Threat score CRITICAL. Every response is now a deception — attacker is trapped.",
    ],
}

_BLOCK_SUGGESTIONS = [
    "Recommend IP block after session analysis completes.",
    "Flag IP for threat intelligence feed submission post-session.",
]


def _fallback(mode: str, global_score: float) -> str:
    msg = random.choice(_FALLBACKS.get(mode, _FALLBACKS["normal"]))
    if global_score > 70:
        msg += " " + random.choice(_BLOCK_SUGGESTIONS)
    return msg


def decide(global_score: float, mode: str, threats: list) -> AgentMessage:
    mode_to_decision = {
        "critical":  "MAXIMIZE_TARPIT",
        "deception": "DECEPTION_ACTIVE",
        "elevated":  "ELEVATE",
        "normal":    "MONITOR",
    }
    decision = mode_to_decision.get(mode, "MONITOR")
    fallback_text = _fallback(mode, global_score)

    if is_configured():
        user_prompt = (
            f"Current system state:\n"
            f"- Global threat score: {global_score:.0f}/100\n"
            f"- Current mode: {mode}\n"
            f"- Active threat types: {', '.join(threats) if threats else 'none'}\n\n"
            f"What is your strategic recommendation?"
        )
        message = llm_call(_SYSTEM, user_prompt, fallback_text)
    else:
        message = fallback_text

    return AgentMessage(
        agent="strategy",
        role="🧠 Strategy Agent",
        message=message,
        decision=decision,
    )
