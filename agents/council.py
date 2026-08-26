"""
agents/council.py  —  Project Argus Agentic Security Council

Architecture:
  - Four specialist agents, each with a PERSISTENT conversation history
  - Each agent has access to ACTION TOOLS it can call (block, escalate, tarpit, etc.)
  - An ORCHESTRATOR runs a reasoning loop: presents the situation, collects
    decisions, executes actions, feeds results back into agent memory
  - All agent decisions are logged as AgentMessage objects for the dashboard

Tool schema (returned by each agent as JSON):
  {
    "reasoning": "...",          # agent's chain-of-thought
    "message":   "...",          # what to display in the Security Council feed
    "decision":  "MONITOR",      # decision label
    "actions":   [               # zero or more concrete actions to execute
      {"tool": "block_ip",       "args": {"ip": "1.2.3.4"}},
      {"tool": "set_mode",       "args": {"mode": "deception"}},
      {"tool": "escalate_tarpit","args": {"ip": "1.2.3.4", "reason": "..."}},
      {"tool": "log_ioc",        "args": {"ioc": "...", "type": "ip"}},
      {"tool": "adjust_threshold","args": {"threshold": "deception", "value": 45}},
      {"tool": "request_intel",  "args": {"ip": "1.2.3.4"}},
      {"tool": "flag_event",     "args": {"event_id": "..."}},
    ]
  }
"""

import json
import time
import threading
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests as http_requests

from utils.models import AgentMessage, ts, uid
from agents.llm import GROQ_API_KEY, GROQ_URL, MODEL
import agents.rl as rl

# ── Token budget per agent call (longer = deeper reasoning) ───────────────────
MAX_TOKENS      = 400
TEMPERATURE     = 0.6
HISTORY_LIMIT   = 20   # messages kept per agent (sliding window)
COOLDOWN_SECS   = 3    # min seconds between agent invocations per IP

# ── Per-agent conversation histories (persistent across calls) ─────────────────
_histories: Dict[str, deque] = {
    "detection": deque(maxlen=HISTORY_LIMIT),
    "strategy":  deque(maxlen=HISTORY_LIMIT),
    "deception": deque(maxlen=HISTORY_LIMIT),
    "analyst":   deque(maxlen=HISTORY_LIMIT),
}

# ── Cooldown tracking ──────────────────────────────────────────────────────────
_last_invoked: Dict[str, float] = {}   # agent_name -> timestamp

# ── Registered action handlers (injected by main.py at startup) ───────────────
_action_handlers: Dict[str, Callable] = {}

# ── Action execution log ───────────────────────────────────────────────────────
_action_log: deque = deque(maxlen=200)


def register_action(name: str, handler: Callable):
    """Register a callable that agents can invoke by tool name."""
    _action_handlers[name] = handler


def get_action_log() -> List[dict]:
    return list(_action_log)


# ── LLM call with tool-use schema ─────────────────────────────────────────────
_TOOL_SCHEMA_REMINDER = """
You MUST respond with ONLY valid JSON — no markdown, no explanation outside JSON.
Schema:
{
  "reasoning": "<your chain-of-thought, 1-3 sentences>",
  "message": "<1-2 sentence status update for the ops dashboard>",
  "decision": "<one of: MONITOR | WATCH | ESCALATE | DECEIVE | TARPIT | BLOCK | STAND_DOWN>",
  "actions": [
    {
      "tool": "<tool_name>",
      "args": { ... }
    }
  ]
}

Available tools and their args:
  block_ip          {"ip": "x.x.x.x"}                       — permanently block this IP
  unblock_ip        {"ip": "x.x.x.x"}                       — remove block
  escalate_tarpit   {"ip": "x.x.x.x", "reason": "..."}      — force this IP into tarpit
  set_mode          {"mode": "normal|elevated|deception|critical"} — override system mode
  adjust_threshold  {"threshold": "elevated|deception|critical", "value": 0-100} — move a scoring threshold
  flag_event        {"event_id": "..."}                      — flag an event for review
  log_ioc           {"ioc": "...", "type": "ip|ua|payload|path"} — add to IOC list
  request_intel     {"ip": "x.x.x.x"}                       — request deeper intel on IP
  send_alert        {"level": "info|warning|critical", "message": "..."} — push alert to ops feed

If no action is needed, use "actions": [].
"""


def _llm_call_with_history(agent_name: str, system: str, user_msg: str) -> dict:
    """
    Call LLM with full conversation history + RL learned policy for this agent.
    Returns parsed JSON dict or a safe fallback.
    """
    history = _histories[agent_name]

    # Inject RL learned policy into system prompt
    rl_context = rl.get_rl_context(agent_name)
    full_system = system + "\n\n" + _TOOL_SCHEMA_REMINDER
    if rl_context:
        full_system += "\n\n" + rl_context

    messages = [{"role": "system", "content": full_system}]
    messages += list(history)
    messages.append({"role": "user", "content": user_msg})

    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type":  "application/json",
    }
    payload = {
        "model":       MODEL,
        "max_tokens":  MAX_TOKENS,
        "temperature": TEMPERATURE,
        "messages":    messages,
        "response_format": {"type": "json_object"},
    }

    try:
        r = http_requests.post(GROQ_URL, headers=headers, json=payload, timeout=10)
        r.raise_for_status()
        raw = r.json()["choices"][0]["message"]["content"].strip()
        parsed = json.loads(raw)

        history.append({"role": "user",      "content": user_msg})
        history.append({"role": "assistant", "content": raw})

        return parsed
    except http_requests.exceptions.HTTPError as e:
        err = f"Groq HTTP {r.status_code}"
        try:
            body = r.json()
            err += f": {body.get('error',{}).get('message', r.text[:120])}"
        except Exception:
            err += f": {r.text[:120]}"
        return {
            "reasoning": err,
            "message":   f"⚠ LLM error: {err}",
            "decision":  "MONITOR",
            "actions":   [],
        }
    except Exception as e:
        return {
            "reasoning": str(e),
            "message":   f"⚠ Agent error: {str(e)[:100]}",
            "decision":  "MONITOR",
            "actions":   [],
        }


def _execute_actions(actions: List[dict], agent_name: str, context: str):
    """Execute tool calls returned by an agent."""
    for action in actions:
        tool = action.get("tool", "")
        args = action.get("args", {})
        handler = _action_handlers.get(tool)
        entry = {
            "id":        uid(),
            "timestamp": ts(),
            "agent":     agent_name,
            "tool":      tool,
            "args":      args,
            "context":   context,
            "result":    None,
        }
        if handler:
            try:
                result = handler(**args)
                entry["result"] = str(result)
            except Exception as e:
                entry["result"] = f"ERROR: {e}"
        else:
            entry["result"] = f"UNKNOWN_TOOL: {tool}"
        _action_log.appendleft(entry)


# ── Agent system prompts ───────────────────────────────────────────────────────
_PROMPTS = {
    "detection": (
        "You are SENTINEL, the Detection Agent of Project Argus — a live API honeypot. "
        "Your mission: analyse every incoming threat signal, identify attack patterns, "
        "fingerprint the attacker, and decide whether to escalate. "
        "You have memory of this attacker's full session. Be precise and technical. "
        "If you've seen this IP before, reference what you know. "
        "NEVER recommend blocking unless the evidence is clear and repeated. "
        "Use tools to log IOCs, flag events, or request deeper intel."
    ),
    "strategy": (
        "You are ARCHON, the Strategy Agent of Project Argus. "
        "You command the overall defensive posture. "
        "You read SENTINEL's findings and decide how to respond: "
        "adjust thresholds, escalate modes, or call for deception deployment. "
        "Think like a SOC commander — calm, decisive, always proportionate. "
        "You can override thresholds and system modes. Use that power wisely. "
        "If SENTINEL has already escalated, confirm or countermand."
    ),
    "deception": (
        "You are MIRAGE, the Deception Agent of Project Argus. "
        "Your job: when attackers must be deceived, craft the most convincing trap. "
        "You know what fake data is being served. Tailor your deception strategy "
        "to this specific attacker's behaviour — if they want DB dumps, serve the "
        "most convincing fake DB dump. If they want credentials, make them feel victorious. "
        "You can force specific IPs into the tarpit. Be creative and ruthless."
    ),
    "analyst": (
        "You are ORACLE, the Analyst Agent of Project Argus. "
        "You synthesise all agent outputs and live data into a real-time threat brief. "
        "You track patterns across multiple sessions and attackers. "
        "Your narrative is displayed live on the ops dashboard — make it vivid, "
        "accurate, and useful to a security operator watching in real time. "
        "You can send alerts if you detect something the other agents missed."
    ),
}


# ── Public API ─────────────────────────────────────────────────────────────────
def reset_histories():
    for h in _histories.values():
        h.clear()
    _last_invoked.clear()


def convene(
    ip: str,
    path: str,
    threats: List[str],
    global_score: float,
    mode: str,
    request_count: int,
    body: str,
    user_agent: str,
    events_summary: str,
    intel_summary: str,
    response_type: str,
) -> List[AgentMessage]:
    """
    Run one full Security Council cycle for a given threat event.
    Returns list of AgentMessage objects (for the dashboard feed).
    Executes any tool calls returned by agents.
    Runs in a background thread — never blocks request handling.
    """
    messages_out: List[AgentMessage] = []
    now = time.time()

    # ── Build shared situation brief ─────────────────────────────────────────
    situation = (
        f"=== LIVE THREAT EVENT ===\n"
        f"Timestamp:     {ts()}\n"
        f"Source IP:     {ip}\n"
        f"Path:          {path}\n"
        f"Method body:   {body[:120] if body else '(none)'}\n"
        f"User-Agent:    {user_agent[:80]}\n"
        f"Threats:       {', '.join(threats) if threats else 'none'}\n"
        f"Global score:  {global_score:.0f}/100\n"
        f"Mode:          {mode}\n"
        f"IP requests:   {request_count}\n"
        f"Response type: {response_type}\n"
        f"\nRecent events: {events_summary}\n"
        f"Intel on IP:   {intel_summary}\n"
    )

    # ── SENTINEL: Detection ───────────────────────────────────────────────────
    cooldown_key = f"detection:{ip}"
    if now - _last_invoked.get(cooldown_key, 0) >= COOLDOWN_SECS:
        _last_invoked[cooldown_key] = now
        det_result = _llm_call_with_history(
            "detection", _PROMPTS["detection"],
            f"{situation}\nAs SENTINEL, report your findings and decide whether to escalate."
        )
        det_actions = det_result.get("actions", [])
        det_decision = det_result.get("decision", "MONITOR")
        _execute_actions(det_actions, "detection", f"IP={ip} path={path}")
        # RL: record this decision for future learning
        sit_summary = f"score={global_score:.0f} threats={','.join(threats) if threats else 'none'} ip={ip}"
        rl.record_decision("detection", ip, sit_summary, det_decision,
                           [a["tool"] for a in det_actions])
        # Score immediate outcome signals
        if det_decision == "ESCALATE" and threats:
            rl.score_outcome(ip, "threat_detected", {"detail": ",".join(threats)})
        messages_out.append(AgentMessage(
            agent="detection", role="🔍 SENTINEL",
            message=det_result.get("message", "Analysis complete."),
            decision=det_decision,
        ))
        _histories["strategy"].append({
            "role": "user",
            "content": f"SENTINEL just reported:\n{det_result.get('message','')}\n"
                       f"Decision: {det_decision}\n"
                       f"Actions taken: {[a['tool'] for a in det_actions]}"
        })

    # ── ARCHON: Strategy ──────────────────────────────────────────────────────
    cooldown_key = f"strategy:{ip}"
    if now - _last_invoked.get(cooldown_key, 0) >= COOLDOWN_SECS:
        _last_invoked[cooldown_key] = now
        strat_result = _llm_call_with_history(
            "strategy", _PROMPTS["strategy"],
            f"{situation}\nAs ARCHON, what is the defensive posture? "
            f"React to SENTINEL's findings (see your history). Use tools if needed."
        )
        strat_actions = strat_result.get("actions", [])
        strat_decision = strat_result.get("decision", "MONITOR")
        _execute_actions(strat_actions, "strategy", f"score={global_score:.0f} mode={mode}")
        sit_summary = f"score={global_score:.0f} mode={mode} ip={ip}"
        rl.record_decision("strategy", ip, sit_summary, strat_decision,
                           [a["tool"] for a in strat_actions])
        # Penalise blocking on low score
        if strat_decision == "BLOCK" and global_score < 40:
            rl.score_outcome(ip, "low_score_block", {"detail": f"score only {global_score:.0f}"})
        if response_type in ("fake", "tarpit"):
            rl.score_outcome(ip, "deception_served")
        messages_out.append(AgentMessage(
            agent="strategy", role="🧠 ARCHON",
            message=strat_result.get("message", "Posture maintained."),
            decision=strat_decision,
        ))

    # ── MIRAGE: Deception (only when actively deceiving) ─────────────────────
    if response_type in ("fake", "tarpit"):
        cooldown_key = f"deception:{ip}"
        if now - _last_invoked.get(cooldown_key, 0) >= COOLDOWN_SECS:
            _last_invoked[cooldown_key] = now
            dec_result = _llm_call_with_history(
                "deception", _PROMPTS["deception"],
                f"{situation}\nAs MIRAGE, describe and optimise the deception strategy for this attacker. "
                f"Should we escalate to tarpit? What fake data maximises time wasted?"
            )
            dec_actions = dec_result.get("actions", [])
            dec_decision = dec_result.get("decision", "DECEIVE")
            _execute_actions(dec_actions, "deception", f"IP={ip} type={response_type}")
            sit_summary = f"response={response_type} threats={','.join(threats) if threats else 'none'} ip={ip}"
            rl.record_decision("deception", ip, sit_summary, dec_decision,
                               [a["tool"] for a in dec_actions])
            if response_type == "tarpit":
                rl.score_outcome(ip, "tarpit_active")
            messages_out.append(AgentMessage(
                agent="deception", role="🎭 MIRAGE",
                message=dec_result.get("message", "Deception active."),
                decision=dec_decision,
            ))

    # ── ORACLE: Analyst (every 5 calls, or on critical) ───────────────────────
    oracle_key = f"analyst_count:{ip}"
    _last_invoked[oracle_key] = _last_invoked.get(oracle_key, 0) + 1
    if _last_invoked[oracle_key] >= 5 or global_score >= 80:
        _last_invoked[oracle_key] = 0
        analyst_result = _llm_call_with_history(
            "analyst", _PROMPTS["analyst"],
            f"{situation}\nAs ORACLE, synthesise the full picture. "
            f"Write the ops narrative. Are there patterns the other agents missed? "
            f"Send an alert if warranted."
        )
        anal_actions = analyst_result.get("actions", [])
        anal_decision = analyst_result.get("decision", "MONITOR")
        _execute_actions(anal_actions, "analyst", f"score={global_score:.0f}")
        sit_summary = f"score={global_score:.0f} events={events_summary[:60]}"
        rl.record_decision("analyst", ip, sit_summary, anal_decision,
                           [a["tool"] for a in anal_actions])
        messages_out.append(AgentMessage(
            agent="analyst", role="🔮 ORACLE",
            message=analyst_result.get("message", "Situation assessed."),
            decision=anal_decision,
        ))
        _last_invoked["oracle_narrative"] = analyst_result.get("message","")

    return messages_out


def get_last_narrative() -> str:
    return _last_invoked.get("oracle_narrative", "")
