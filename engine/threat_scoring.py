"""
engine/threat_scoring.py
Maintains per-IP counters and returns an evolving threat score 0-100.
"""
import time
from collections import defaultdict
from typing import Dict, List

# ── Per-IP state (in-process; good enough for a demo) ─────────────────────────
_ip_score: Dict[str, float] = defaultdict(float)
_ip_requests: Dict[str, int] = defaultdict(int)
_ip_last_seen: Dict[str, float] = defaultdict(float)
_ip_threats: Dict[str, List[str]] = defaultdict(list)

# Global system threat score (0-100)
_global_score: float = 0.0

DECAY_RATE = 0.02          # % of score lost per second of inactivity
RAPID_FIRE_WINDOW = 10     # seconds
RAPID_FIRE_THRESHOLD = 8   # requests within window = +20 pts


def update(ip: str, new_threats: List[str], raw_increment: float) -> float:
    """
    Apply raw_increment for new threats, factor in rapid-fire penalty,
    decay old scores.  Returns the current *global* threat score.
    """
    global _global_score

    now = time.time()
    last = _ip_last_seen[ip]
    elapsed = now - last if last else 0

    # Decay IP score based on inactivity
    if elapsed > 2:
        _ip_score[ip] *= max(0.0, 1.0 - DECAY_RATE * elapsed)

    # Accumulate
    _ip_score[ip] = min(100.0, _ip_score[ip] + raw_increment)
    _ip_requests[ip] += 1
    _ip_last_seen[ip] = now
    _ip_threats[ip].extend(new_threats)

    # Rapid-fire bonus — reuse all requests seen in window
    # (simplified: just check total count)
    if _ip_requests[ip] >= RAPID_FIRE_THRESHOLD:
        _ip_score[ip] = min(100.0, _ip_score[ip] + 20)

    # Global score = max across all IPs, with slight decay
    if elapsed > 0:
        _global_score *= max(0.0, 1.0 - DECAY_RATE * 0.5 * elapsed)

    _global_score = max(_global_score, _ip_score[ip])
    _global_score = min(100.0, _global_score)

    return round(_global_score, 1)


def get_global_score() -> float:
    return round(_global_score, 1)


def get_ip_score(ip: str) -> float:
    return round(_ip_score.get(ip, 0.0), 1)


def get_ip_threats(ip: str) -> List[str]:
    return list(set(_ip_threats.get(ip, [])))


def reset():
    global _global_score
    _ip_score.clear()
    _ip_requests.clear()
    _ip_last_seen.clear()
    _ip_threats.clear()
    _global_score = 0.0
