"""
agents/rl.py  —  Project Argus Reinforcement Learning Engine
=============================================================
Implements experience-based policy learning for the four agents.

How it works:
  1. Every agent decision is stored as an Experience: (situation, action, outcome)
  2. Outcomes are scored with a reward signal based on observable results:
       + Attack halted after block          → +10
       + Tarpit wasted attacker time        → +5 per minute
       + Threat detected before escalation  → +3
       + Deception served (not blocked)     → +2
       - False positive / legit IP blocked  → -8
       - Attack continued after MONITOR     → -4
       - Agent used BLOCK on low score      → -3
  3. Top-N experiences per agent are injected as "prior knowledge" into
     the system prompt, so the model learns from its own history.
  4. Per-agent Q-values for each decision type track long-run performance.

The RL context is automatically included in every council.py agent call.
"""

import time
import json
import threading
from collections import defaultdict, deque
from typing import Dict, List, Optional

# ── Config ─────────────────────────────────────────────────────────────────────
MAX_EXPERIENCES   = 200   # total experience buffer per agent
TOP_K_INJECT      = 4     # how many top experiences to inject into prompts
REWARD_DECAY      = 0.95  # decay factor for older experiences
MIN_REWARD_INJECT = 2.0   # only inject experiences with reward >= this

# ── Data structures ────────────────────────────────────────────────────────────
class Experience:
    __slots__ = ("timestamp","situation_summary","decision","actions_taken",
                 "reward","outcome_note","agent")
    def __init__(self, agent, situation_summary, decision, actions_taken):
        self.timestamp        = time.time()
        self.agent            = agent
        self.situation_summary = situation_summary
        self.decision         = decision
        self.actions_taken    = list(actions_taken)
        self.reward           = 0.0
        self.outcome_note     = ""

    def to_dict(self):
        return {
            "agent":    self.agent,
            "ts":       int(self.timestamp),
            "situation":self.situation_summary,
            "decision": self.decision,
            "actions":  self.actions_taken,
            "reward":   round(self.reward, 2),
            "outcome":  self.outcome_note,
        }


# ── Per-agent experience buffers ───────────────────────────────────────────────
_experiences: Dict[str, deque] = {
    "detection": deque(maxlen=MAX_EXPERIENCES),
    "strategy":  deque(maxlen=MAX_EXPERIENCES),
    "deception": deque(maxlen=MAX_EXPERIENCES),
    "analyst":   deque(maxlen=MAX_EXPERIENCES),
}

# ── Q-values: agent -> decision -> running average reward ─────────────────────
_q_values: Dict[str, Dict[str, float]] = {
    a: defaultdict(float) for a in ("detection","strategy","deception","analyst")
}
_q_counts: Dict[str, Dict[str, int]] = {
    a: defaultdict(int) for a in ("detection","strategy","deception","analyst")
}

# ── Pending experiences (awaiting outcome scoring) ────────────────────────────
# ip -> list of Experience objects waiting for outcome
_pending: Dict[str, List[Experience]] = defaultdict(list)

_lock = threading.Lock()


# ── Record a new decision ──────────────────────────────────────────────────────
def record_decision(agent: str, ip: str, situation_summary: str,
                    decision: str, actions_taken: List[str]) -> Experience:
    """Call this when an agent makes a decision. Returns the Experience object."""
    exp = Experience(agent, situation_summary, decision, actions_taken)
    with _lock:
        _pending[ip].append(exp)
    return exp


# ── Score outcomes (call this when we can observe what happened) ───────────────
def score_outcome(ip: str, event: str, context: dict = None):
    """
    Called by main.py when observable outcomes happen for an IP.
    Events: 'blocked', 'rotation_blocked', 'tarpit_active', 'attack_continued',
            'time_wasted', 'threat_detected', 'deception_served', 'false_positive'
    """
    context = context or {}
    with _lock:
        pending = list(_pending.get(ip, []))

    if not pending:
        return

    reward_map = {
        "blocked":          10.0,
        "rotation_blocked":  8.0,
        "tarpit_active":     3.0,
        "time_wasted":       context.get("minutes", 1) * 5.0,
        "threat_detected":   3.0,
        "deception_served":  2.0,
        "attack_continued": -4.0,
        "false_positive":   -8.0,
        "low_score_block":  -3.0,
    }

    reward = reward_map.get(event, 0.0)
    note   = event.replace("_", " ").upper()
    if context.get("detail"):
        note += f": {context['detail']}"

    with _lock:
        for exp in pending:
            # Apply time decay — older pending experiences get less credit
            age_secs = time.time() - exp.timestamp
            decay    = REWARD_DECAY ** (age_secs / 30.0)
            exp.reward      += reward * decay
            exp.outcome_note = note

        # Flush fully scored experiences into the main buffer
        scored = [e for e in pending if abs(e.reward) > 0.1]
        for exp in scored:
            _experiences[exp.agent].append(exp)
            # Update Q-value for this decision
            q = _q_values[exp.agent]
            n = _q_counts[exp.agent]
            d = exp.decision
            n[d] += 1
            q[d] += (exp.reward - q[d]) / n[d]   # running average

        # Remove flushed from pending
        remaining = [e for e in pending if e not in scored]
        if remaining:
            _pending[ip] = remaining
        elif ip in _pending:
            del _pending[ip]


def flush_pending(ip: str):
    """Force-flush all pending experiences for an IP (e.g. on block)."""
    with _lock:
        for exp in _pending.get(ip, []):
            _experiences[exp.agent].append(exp)
            q = _q_values[exp.agent]
            n = _q_counts[exp.agent]
            d = exp.decision
            n[d] += 1
            q[d] += (exp.reward - q[d]) / n[d]
        if ip in _pending:
            del _pending[ip]


# ── Build RL context string for injection into agent prompts ───────────────────
def get_rl_context(agent: str) -> str:
    """
    Returns a compact string summarising learned policy for this agent.
    Injected into system prompts so the LLM learns from past decisions.
    """
    with _lock:
        exps = list(_experiences[agent])
        q    = dict(_q_values[agent])

    if not exps and not q:
        return ""

    lines = ["=== YOUR LEARNED POLICY (from past decisions) ==="]

    # Q-value summary — what decisions have worked best
    if q:
        sorted_q = sorted(q.items(), key=lambda x: x[1], reverse=True)
        lines.append("Decision effectiveness (avg reward, higher = better):")
        for decision, val in sorted_q[:6]:
            bar = "▓" * max(0, int((val + 10) / 3)) + "░" * max(0, int((10 - val) / 3))
            lines.append(f"  {decision:<20} {val:+.1f}  {bar}")

    # Top experiences to learn from
    top = sorted(
        [e for e in exps if e.reward >= MIN_REWARD_INJECT],
        key=lambda e: e.reward, reverse=True
    )[:TOP_K_INJECT]

    if top:
        lines.append("Top past decisions to replicate:")
        for e in top:
            lines.append(
                f"  [{e.decision}] {e.situation_summary[:80]} "
                f"→ {e.outcome_note} (reward {e.reward:+.1f})"
            )

    # Worst experiences to avoid
    worst = sorted(
        [e for e in exps if e.reward < -1.0],
        key=lambda e: e.reward
    )[:2]

    if worst:
        lines.append("Decisions to AVOID repeating:")
        for e in worst:
            lines.append(
                f"  [{e.decision}] {e.situation_summary[:80]} "
                f"→ {e.outcome_note} (reward {e.reward:+.1f})"
            )

    lines.append("Apply this learned policy — favour high-reward decisions.")
    lines.append("=== END LEARNED POLICY ===")
    return "\n".join(lines)


# ── Public stats for dashboard ─────────────────────────────────────────────────
def get_stats() -> dict:
    with _lock:
        stats = {}
        for agent in _experiences:
            exps = list(_experiences[agent])
            q    = dict(_q_values[agent])
            stats[agent] = {
                "total_experiences": len(exps),
                "avg_reward":        round(sum(e.reward for e in exps) / len(exps), 2) if exps else 0.0,
                "best_decision":     max(q, key=q.get) if q else None,
                "worst_decision":    min(q, key=q.get) if q else None,
                "q_values":          {k: round(v, 2) for k, v in q.items()},
            }
        return stats


def reset():
    with _lock:
        for buf in _experiences.values():
            buf.clear()
        for agent in _q_values:
            _q_values[agent].clear()
            _q_counts[agent].clear()
        _pending.clear()
