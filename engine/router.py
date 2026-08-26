"""
engine/router.py
Classifies each request into a response mode based on current threat score.
"""
from typing import Tuple

# Thresholds
ELEVATED_THRESHOLD = 25.0
DECEPTION_THRESHOLD = 55.0
CRITICAL_THRESHOLD = 80.0


def classify_mode(global_score: float) -> str:
    """Map a numeric score to a system mode label."""
    if global_score >= CRITICAL_THRESHOLD:
        return "critical"
    elif global_score >= DECEPTION_THRESHOLD:
        return "deception"
    elif global_score >= ELEVATED_THRESHOLD:
        return "elevated"
    else:
        return "normal"


def route_request(
    path: str,
    threats: list,
    global_score: float,
    ip_score: float,
) -> Tuple[str, str]:
    """
    Returns (response_type, mode).
    response_type: "real" | "fake" | "tarpit"
    mode          : "normal" | "elevated" | "deception" | "critical"
    """
    mode = classify_mode(global_score)

    if mode == "normal":
        return "real", mode

    if mode == "elevated":
        # Serve real responses but log everything
        if threats:
            return "fake", mode
        return "real", mode

    if mode in ("deception", "critical"):
        # All responses are now fake / tarpit
        if ip_score >= CRITICAL_THRESHOLD or "SQL_INJECTION" in threats:
            return "tarpit", mode
        return "fake", mode

    return "real", mode
