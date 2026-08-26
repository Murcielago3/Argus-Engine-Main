"""
api/main.py  —  Project Argus v2 — Fully Agentic FastAPI Server

The Security Council (council.py) now drives the system:
  - Agents have persistent conversation history
  - Agents call tools that execute real actions (block, escalate, adjust thresholds)
  - Orchestrator coordinates all four agents per threat event
  - Every agent decision is reflected in system state immediately
"""
import time, random, socket, threading
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Set

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from engine import threat_scoring, deception as dec_engine
from engine.scanner import scan_target
from utils.detection import detect_threats
from utils.models import (
    LoginRequest, RequestLog, TarpitSession, AttackerIntel,
    SecurityEvent, AgentMessage, SystemState, EndpointStatus,
    DiscoveredEndpoint, ScanState, ts, ts_full, uid,
)
import agents.council as council
from agents.llm import call as llm_call
import agents.rl as rl

# ── Shared state ───────────────────────────────────────────────────────────────
_request_logs:    deque                         = deque(maxlen=500)
_events:          deque                         = deque(maxlen=500)
_agent_messages:  deque                         = deque(maxlen=300)
_tarpit_sessions: Dict[str, TarpitSession]      = {}
_attacker_intel:  Dict[str, AttackerIntel]      = {}
_blocked_ips:     Set[str]                      = set()
_bait_endpoints:  Dict[str, EndpointStatus]     = {}
_discovered:      Dict[str, DiscoveredEndpoint] = {}
_scan_state:      ScanState                     = ScanState()
_state:           SystemState                   = SystemState()
_ioc_list:        List[dict]                    = []
_alerts:          deque                         = deque(maxlen=100)

# ── IP rotation detection ──────────────────────────────────────────────────────
# Tracks per-IP request timestamps in a sliding window.
# When any IP gets blocked, ROTATION MODE activates for ROTATION_MODE_SECS.
# Any new IP that fires >= ROTATION_RAPID_THRESHOLD requests within
# ROTATION_WINDOW_SECS is instantly auto-blocked as a rotating attacker.
_ip_req_times:          Dict[str, deque] = {}   # ip -> deque of timestamps
_rotation_mode_until:   float            = 0.0  # epoch time when mode expires
ROTATION_MODE_SECS      = 45    # how long rotation mode stays active after a block
ROTATION_WINDOW_SECS    = 8.0   # sliding window to count rapid requests
ROTATION_RAPID_THRESHOLD = 5    # requests in that window = auto-block in rotation mode

# Dynamic thresholds (agents can adjust these)
_thresholds = {
    "elevated":   25.0,
    "deception":  55.0,
    "critical":   80.0,
}

# ── Bait endpoints ─────────────────────────────────────────────────────────────
for _m, _p in [
    ("GET","/"),("POST","/api/auth/login"),("GET","/api/users"),
    ("GET","/api/admin/dashboard"),("GET","/internal-admin"),("GET","/admin"),
    ("GET","/.env"),("GET","/config"),("GET","/backup"),("GET","/api/db/dump"),
    ("POST","/api/search"),("GET","/robots.txt"),("GET","/.git/config"),
    ("GET","/phpmyadmin"),("GET","/wp-admin"),("GET","/server-status"),
    ("GET","/shell"),("GET","/console"),
]:
    _bait_endpoints[f"{_m}:{_p}"] = EndpointStatus(path=_p, method=_m)


# ════════════════════════════════════════════════════════════════════════════════
# ACTION TOOL HANDLERS  (registered with council.py so agents can call them)
# ════════════════════════════════════════════════════════════════════════════════

def _tool_block_ip(ip: str) -> str:
    global _rotation_mode_until
    _blocked_ips.add(ip)
    _state.blocked_ips = list(_blocked_ips)
    if ip in _tarpit_sessions:
        _tarpit_sessions[ip].blocked = True
    _events.appendleft(SecurityEvent(
        severity="critical", event_type="AUTO_BLOCK",
        description=f"Agent auto-blocked {ip}", ip=ip,
    ))
    # Activate rotation detection — watch for a new IP taking over immediately
    _rotation_mode_until = time.time() + ROTATION_MODE_SECS
    _alerts.appendleft({
        "id": uid(), "timestamp": ts(), "level": "warning",
        "message": f"IP {ip} blocked — ROTATION DETECTION active for {ROTATION_MODE_SECS}s. "
                   f"Any new IP sending rapid requests will be auto-blocked.",
        "source": "rotation_guard",
    })
    # RL: reward all agents that contributed to this block
    rl.score_outcome(ip, "blocked", {"detail": f"manual or agent block"})
    rl.flush_pending(ip)
    return f"blocked:{ip}"

def _tool_unblock_ip(ip: str) -> str:
    _blocked_ips.discard(ip)
    _state.blocked_ips = list(_blocked_ips)
    if ip in _tarpit_sessions:
        _tarpit_sessions[ip].blocked = False
    return f"unblocked:{ip}"

def _tool_escalate_tarpit(ip: str, reason: str = "") -> str:
    if ip not in _tarpit_sessions:
        _tarpit_sessions[ip] = TarpitSession(ip=ip, attacker_name=_random_hacker_name())
        _state.tarpit_sessions += 1
    _tarpit_sessions[ip].time_wasted_seconds += 30   # instant 30s penalty
    _events.appendleft(SecurityEvent(
        severity="high", event_type="TARPIT_ESCALATED",
        description=f"Agent escalated {ip} to deep tarpit: {reason}", ip=ip,
    ))
    return f"tarpit_escalated:{ip}"

def _tool_set_mode(mode: str) -> str:
    valid = ("normal","elevated","deception","critical")
    if mode not in valid:
        return f"invalid_mode:{mode}"
    _state.mode = mode
    return f"mode_set:{mode}"

def _tool_adjust_threshold(threshold: str, value: float) -> str:
    if threshold in _thresholds:
        old = _thresholds[threshold]
        _thresholds[threshold] = max(1.0, min(99.0, float(value)))
        return f"threshold:{threshold} {old:.0f}->{_thresholds[threshold]:.0f}"
    return f"unknown_threshold:{threshold}"

def _tool_flag_event(event_id: str) -> str:
    for evt in _events:
        if evt.id == event_id:
            evt.flagged = True
            if event_id not in _state.flagged_event_ids:
                _state.flagged_event_ids.append(event_id)
            return f"flagged:{event_id}"
    return f"event_not_found:{event_id}"

def _tool_log_ioc(ioc: str, type: str = "ip") -> str:
    entry = {"id": uid(), "timestamp": ts(), "type": type, "ioc": ioc, "source": "agent"}
    _ioc_list.append(entry)
    return f"ioc_logged:{type}:{ioc}"

def _tool_request_intel(ip: str) -> str:
    """Force an immediate LLM profile generation for this IP."""
    if ip in _attacker_intel:
        intel = _attacker_intel[ip]
        def _gen():
            if ip in _attacker_intel:
                _attacker_intel[ip].llm_profile = _build_llm_profile(_attacker_intel[ip])
        threading.Thread(target=_gen, daemon=True).start()
        return f"intel_requested:{ip}"
    return f"no_intel_for:{ip}"

def _tool_send_alert(level: str, message: str) -> str:
    alert = {"id": uid(), "timestamp": ts(), "level": level, "message": message, "source": "agent"}
    _alerts.appendleft(alert)
    return f"alert_sent:{level}"

# Register all tools with the council
council.register_action("block_ip",          _tool_block_ip)
council.register_action("unblock_ip",        _tool_unblock_ip)
council.register_action("escalate_tarpit",   _tool_escalate_tarpit)
council.register_action("set_mode",          _tool_set_mode)
council.register_action("adjust_threshold",  _tool_adjust_threshold)
council.register_action("flag_event",        _tool_flag_event)
council.register_action("log_ioc",           _tool_log_ioc)
council.register_action("request_intel",     _tool_request_intel)
council.register_action("send_alert",        _tool_send_alert)


# ── Router (uses dynamic thresholds) ──────────────────────────────────────────
def _classify_mode(score: float) -> str:
    if score >= _thresholds["critical"]:   return "critical"
    if score >= _thresholds["deception"]:  return "deception"
    if score >= _thresholds["elevated"]:   return "elevated"
    return "normal"

def _route_request(path, threats, global_score, ip_score):
    mode = _state.mode if _state.mode != "normal" else _classify_mode(global_score)
    if mode == "normal":                        return "real", mode
    if mode == "elevated":
        return ("fake", mode) if threats else ("real", mode)
    if mode in ("deception","critical"):
        if ip_score >= _thresholds["critical"] or "SQL_INJECTION" in threats:
            return "tarpit", mode
        return "fake", mode
    return "real", mode


# ── Helpers ────────────────────────────────────────────────────────────────────
def _severity(score):
    if score >= 80: return "critical"
    if score >= 55: return "high"
    if score >= 25: return "medium"
    return "low"

def _random_hacker_name():
    a = ["Silent","Dark","Shadow","Phantom","Ghost","Iron","Neon","Null","Void","Zero"]
    n = ["Fox","Viper","Wolf","Hawk","Cobra","Lynx","Eagle","Byte","Root","Cipher"]
    return f"{random.choice(a)} {random.choice(n)}"

def _get_ip(request):
    for h in ("x-forwarded-for","x-real-ip"):
        v = request.headers.get(h)
        if v: return v.split(",")[0].strip()
    sim = request.headers.get("x-simulated-ip")
    if sim: return sim
    return request.client.host if request.client else "127.0.0.1"

def _fingerprint_tool(ua, paths):
    ua_l = ua.lower()
    for kw, label in [("sqlmap","sqlmap"),("nikto","Nikto"),("nmap","nmap"),
                      ("gobuster","GoBuster"),("dirbuster","DirBuster"),("wfuzz","WFuzz")]:
        if kw in ua_l: return label
    if "python-requests" in ua_l: return "python-requests"
    if "curl" in ua_l: return "curl"
    return None

def _resolve_hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return None

def _build_llm_profile(intel):
    system = (
        "You are a threat intelligence analyst. Given attacker data, "
        "write a concise 2-sentence profile: skill level, motivation, tools. Direct, no markdown."
    )
    user = (
        f"IP: {intel.ip}\nTool: {intel.tool_fingerprint or 'unknown'}\n"
        f"Paths: {', '.join(intel.paths_probed[:15])}\n"
        f"Attack types: {', '.join(set(intel.threat_types))}\n"
        f"UAs: {', '.join(intel.user_agents[:3])}\nRequests: {intel.total_requests}"
    )
    return llm_call(system, user, f"Attacker from {intel.ip}. Tool: {intel.tool_fingerprint or 'unknown'}.")

def _update_intel(ip, path, ua, threats, body):
    if ip not in _attacker_intel:
        _attacker_intel[ip] = AttackerIntel(ip=ip)
        def _res():
            h = _resolve_hostname(ip)
            if h and ip in _attacker_intel: _attacker_intel[ip].hostname = h
        threading.Thread(target=_res, daemon=True).start()
    intel = _attacker_intel[ip]
    intel.last_seen      = ts_full()
    intel.total_requests += 1
    if ua   and ua   not in intel.user_agents:  intel.user_agents.append(ua)
    if path and path not in intel.paths_probed: intel.paths_probed.append(path)
    if body and len(body) > 3 and body not in intel.payloads: intel.payloads.append(body[:200])
    for t in threats:
        if t not in intel.threat_types: intel.threat_types.append(t)
    if not intel.tool_fingerprint:
        fp = _fingerprint_tool(ua, intel.paths_probed)
        if fp: intel.tool_fingerprint = fp
    nr, np = len(set(intel.threat_types)), intel.total_requests
    if nr >= 3 or np >= 20:                   intel.risk_label = "targeted"
    elif "SQL_INJECTION" in intel.threat_types: intel.risk_label = "sql_attacker"
    elif intel.tool_fingerprint:               intel.risk_label = "script_kiddie"
    elif np < 5:                               intel.risk_label = "bot"
    else:                                      intel.risk_label = "unknown"
    if intel.total_requests == 5 and not intel.llm_profile:
        def _prof():
            if ip in _attacker_intel:
                _attacker_intel[ip].llm_profile = _build_llm_profile(_attacker_intel[ip])
        threading.Thread(target=_prof, daemon=True).start()

def _update_bait_ep(method, path, ip, is_threat):
    clean = path.split("?")[0]
    key   = f"{method}:{clean}"
    if key not in _bait_endpoints:
        _bait_endpoints[key] = EndpointStatus(path=clean, method=method)
    ep = _bait_endpoints[key]
    ep.hit_count += 1; ep.last_hit = ts(); ep.last_ip = ip
    if is_threat:
        ep.threat_hits += 1
        ep.status = "under_attack" if ep.threat_hits >= 3 else "probed"
    elif ep.status == "clean":
        ep.status = "probed"

def _update_discovered_ep(method, path, ip, is_threat):
    clean = path.split("?")[0]
    ep = _discovered.get(f"{method}:{clean}") or _discovered.get(f"GET:{clean}")
    if not ep: return
    ep.hit_count += 1; ep.last_hit = ts(); ep.last_ip = ip
    if is_threat:
        ep.threat_hits += 1
        ep.status = "under_attack" if ep.threat_hits >= 2 else "probed"
    elif ep.status == "discovered":
        ep.status = "active"

def _build_events_summary(ip: str) -> str:
    ip_events = [e for e in list(_events)[:20] if e.ip == ip]
    if not ip_events: return "No prior events from this IP."
    types = list({e.event_type for e in ip_events})
    return f"{len(ip_events)} events: {', '.join(types)}"

def _build_intel_summary(ip: str) -> str:
    intel = _attacker_intel.get(ip)
    if not intel: return "No intel collected yet."
    return (
        f"Tool={intel.tool_fingerprint or 'unknown'}, "
        f"Risk={intel.risk_label}, "
        f"Paths={len(intel.paths_probed)}, "
        f"Threats={', '.join(set(intel.threat_types))}, "
        f"Host={intel.hostname or 'unresolved'}"
    )


def _rotation_check(ip: str) -> bool:
    """
    Returns True and auto-blocks if this IP is rotating in after a block.
    Tracks a sliding window of request timestamps per IP.
    Called BEFORE normal processing so the request never gets handled.
    """
    global _rotation_mode_until
    now = time.time()

    # Maintain sliding window for this IP
    if ip not in _ip_req_times:
        _ip_req_times[ip] = deque()
    window = _ip_req_times[ip]
    window.append(now)
    # Drop timestamps older than the window
    while window and window[0] < now - ROTATION_WINDOW_SECS:
        window.popleft()

    # Only enforce if rotation mode is currently active
    if now > _rotation_mode_until:
        return False

    rate = len(window)
    if rate >= ROTATION_RAPID_THRESHOLD:
        # Auto-block this rotating attacker
        _blocked_ips.add(ip)
        _state.blocked_ips = list(_blocked_ips)
        if ip in _tarpit_sessions:
            _tarpit_sessions[ip].blocked = True
        _events.appendleft(SecurityEvent(
            severity="critical", event_type="ROTATION_BLOCK",
            description=(
                f"IP rotation detected — {ip} auto-blocked "
                f"({rate} requests in {ROTATION_WINDOW_SECS:.0f}s after previous block)"
            ),
            ip=ip,
        ))
        _alerts.appendleft({
            "id": uid(), "timestamp": ts(), "level": "critical",
            "message": (
                f"ROTATION BLOCK: {ip} fired {rate} requests in {ROTATION_WINDOW_SECS:.0f}s "
                f"immediately after a block — identified as rotating attacker and auto-blocked."
            ),
            "source": "rotation_guard",
        })
        # Keep rotation mode alive — another IP may rotate in next
        _rotation_mode_until = now + ROTATION_MODE_SECS
        # Log IOC
        _ioc_list.append({
            "id": uid(), "timestamp": ts(), "type": "ip",
            "ioc": ip, "source": "rotation_guard",
        })
        # RL reward
        rl.score_outcome(ip, "rotation_blocked", {"detail": f"{rate} req/{ROTATION_WINDOW_SECS:.0f}s"})
        rl.flush_pending(ip)
        return True  # Caller should return 404 immediately
    return False


# ── Core request processor ─────────────────────────────────────────────────────
def _process_request(ip, method, path, body, ua) -> RequestLog:
    global _state
    if ip in _blocked_ips:
        return RequestLog(ip=ip, method=method, path=path,
                          mode="blocked", response_served="blocked", threat_score=100)

    # ── Rotation detection — block immediately if rotating attacker ───────────
    if _rotation_check(ip):
        return RequestLog(ip=ip, method=method, path=path,
                          mode="blocked", response_served="blocked", threat_score=100)

    threats, raw_score  = detect_threats(path, body, ua, method)
    global_score        = threat_scoring.update(ip, threats, raw_score)
    ip_score            = threat_scoring.get_ip_score(ip)
    response_type, mode = _route_request(path, threats, global_score, ip_score)

    log = RequestLog(ip=ip, method=method, path=path,
                     body=body[:300] if body else None,
                     threat_score=global_score, threats_detected=threats,
                     mode=mode, response_served=response_type)
    _request_logs.appendleft(log)
    _state.total_requests += 1
    _state.threat_score    = global_score
    if _state.mode == "normal":     # don't overwrite agent-set modes
        _state.mode = mode

    _update_bait_ep(method, path, ip, bool(threats))
    _update_discovered_ep(method, path, ip, bool(threats))

    if threats:
        for t in threats:
            _events.appendleft(SecurityEvent(
                severity=_severity(global_score), event_type=t,
                description=f"{t} from {ip} on {path}", ip=ip,
            ))

    if threats or global_score >= 15:
        _update_intel(ip, path, ua, threats, body)

    # ── Agentic Security Council (background thread) ──────────────────────────
    if threats or global_score >= 25:
        events_summary = _build_events_summary(ip)
        intel_summary  = _build_intel_summary(ip)
        req_count      = sum(1 for r in _request_logs if r.ip == ip)

        def _run_council():
            msgs = council.convene(
                ip=ip, path=path, threats=threats,
                global_score=global_score, mode=mode,
                request_count=req_count, body=body,
                user_agent=ua, events_summary=events_summary,
                intel_summary=intel_summary, response_type=response_type,
            )
            for m in reversed(msgs):
                _agent_messages.appendleft(m)
            # Update narrative from ORACLE
            narr = council.get_last_narrative()
            if narr:
                _state.attack_narrative = narr

        threading.Thread(target=_run_council, daemon=True).start()

    # ── Tarpit session tracking ───────────────────────────────────────────────
    if response_type == "tarpit":
        if ip not in _tarpit_sessions:
            _tarpit_sessions[ip] = TarpitSession(ip=ip, attacker_name=_random_hacker_name())
            _state.tarpit_sessions += 1
        s = _tarpit_sessions[ip]
        s.requests_count     += 1
        s.fake_data_served_mb = round(s.fake_data_served_mb + dec_engine.fake_data_size_mb(), 3)
        s.time_wasted_seconds = round(s.time_wasted_seconds + random.uniform(3, 12), 1)
        _state.total_time_wasted  = round(sum(x.time_wasted_seconds for x in _tarpit_sessions.values()), 1)
        _state.total_fake_data_mb = round(sum(x.fake_data_served_mb  for x in _tarpit_sessions.values()), 3)
        # RL: reward for wasting attacker time
        if s.time_wasted_seconds % 60 < 12:   # roughly every minute
            rl.score_outcome(ip, "time_wasted", {"minutes": round(s.time_wasted_seconds / 60, 1)})

    return log


# ── App ────────────────────────────────────────────────────────────────────────
app = FastAPI(title="Project Argus", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ════════════════════════════════════════════════════════════════════════════════
# BAIT ENDPOINTS
# ════════════════════════════════════════════════════════════════════════════════
@app.get("/")
async def root(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    log = _process_request(ip,"GET","/","",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    return {"status":"ok"}

@app.post("/api/auth/login")
async def login(login_req: LoginRequest, request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    body = f"username={login_req.username} password={login_req.password}"
    log = _process_request(ip,"POST","/api/auth/login",body,ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_credentials()
    if login_req.password == "argus_demo": return {"status":"success","token":uid(),"role":"viewer"}
    raise HTTPException(401,"Invalid credentials")

@app.get("/api/users")
async def list_users(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    log = _process_request(ip,"GET","/api/users","",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_user_list(count=20)
    return {"users":[],"message":"Authentication required"}

@app.get("/api/admin/dashboard")
async def admin_dashboard(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    log = _process_request(ip,"GET","/api/admin/dashboard","",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_admin_dashboard()
    raise HTTPException(403)

@app.get("/internal-admin")
@app.get("/admin")
@app.get("/administrator")
async def admin_panel(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    log = _process_request(ip,"GET",request.url.path,"",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_admin_dashboard()
    raise HTTPException(404)

@app.get("/.env")
@app.get("/config")
@app.get("/backup")
async def sensitive_file(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    path = request.url.path
    log = _process_request(ip,"GET",path,"",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"):
        if ".env" in path: return JSONResponse(content={"raw":dec_engine.fake_env_file()})
        return dec_engine.fake_config_file()
    raise HTTPException(404)

@app.get("/api/db/dump")
async def db_dump(request: Request, table: str = "users"):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    log = _process_request(ip,"GET","/api/db/dump",f"table={table}",ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_db_dump(table=table,rows=50)
    raise HTTPException(403)

@app.post("/api/search")
async def search(request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    try: body_str = (await request.body()).decode("utf-8",errors="replace")
    except: body_str = ""
    log = _process_request(ip,"POST","/api/search",body_str,ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_user_list(count=10)
    return {"results":[],"total":0}


# ════════════════════════════════════════════════════════════════════════════════
# MONITOR ENDPOINTS
# ════════════════════════════════════════════════════════════════════════════════
@app.get("/monitor/state")
async def monitor_state():
    s = _state.model_dump()
    s["blocked_ips"] = list(_blocked_ips)
    s["thresholds"]  = dict(_thresholds)
    now = time.time()
    s["rotation_mode"]          = now < _rotation_mode_until
    s["rotation_mode_secs_left"] = max(0, round(_rotation_mode_until - now, 1))
    return s

@app.get("/monitor/events")
async def monitor_events(limit: int = 100):
    return [e.model_dump() for e in list(_events)[:limit]]

@app.get("/monitor/sessions")
async def monitor_sessions():
    return [s.model_dump() for s in _tarpit_sessions.values()]

@app.get("/monitor/messages")
async def monitor_messages(limit: int = 60):
    return [m.model_dump() for m in list(_agent_messages)[:limit]]

@app.get("/monitor/logs")
async def monitor_logs(limit: int = 100):
    return [r.model_dump() for r in list(_request_logs)[:limit]]

@app.get("/monitor/intel")
async def monitor_intel():
    return [i.model_dump() for i in _attacker_intel.values()]

@app.get("/monitor/bait_endpoints")
async def monitor_bait_endpoints():
    return [e.model_dump() for e in _bait_endpoints.values()]

@app.get("/monitor/discovered")
async def monitor_discovered():
    return [e.model_dump() for e in _discovered.values()]

@app.get("/monitor/scan_state")
async def monitor_scan_state():
    return _scan_state.model_dump()

@app.get("/monitor/actions")
async def monitor_actions():
    return council.get_action_log()

@app.get("/monitor/iocs")
async def monitor_iocs():
    return _ioc_list

@app.get("/monitor/alerts")
async def monitor_alerts():
    return list(_alerts)

@app.get("/monitor/thresholds")
async def monitor_thresholds():
    return dict(_thresholds)

@app.get("/monitor/rl")
async def monitor_rl():
    """RL stats — per-agent Q-values and experience counts."""
    from agents import llm as _llm
    stats = rl.get_stats()
    return {"agents": stats, "llm_last_error": _llm.last_error}


# ════════════════════════════════════════════════════════════════════════════════
# ADMIN ACTIONS
# ════════════════════════════════════════════════════════════════════════════════
@app.post("/admin/scan")
async def trigger_scan(request: Request):
    global _scan_state, _discovered
    body = await request.json()
    target_url = body.get("target_url","").strip().rstrip("/")
    if not target_url: raise HTTPException(400,"target_url required")
    if _scan_state.status == "scanning":
        return {"status":"already_scanning"}
    _scan_state = ScanState(target_url=target_url, status="scanning", started_at=ts_full())
    _discovered.clear()
    def _run():
        global _scan_state
        try:
            def _prog(phase, count):
                _scan_state.phase = phase; _scan_state.endpoints_found = count
            for ep in scan_target(target_url, progress_cb=_prog):
                _discovered[f"{ep.method}:{ep.path}"] = ep
            _scan_state.status = "done"
            _scan_state.endpoints_found = len(_discovered)
            _scan_state.finished_at = ts_full()
        except Exception as e:
            _scan_state.status = "error"; _scan_state.error = str(e)
            _scan_state.finished_at = ts_full()
    threading.Thread(target=_run, daemon=True).start()
    return {"status":"started","target":target_url}

@app.post("/admin/block/{ip}")
async def block_ip(ip: str):
    _tool_block_ip(ip)
    return {"status":"blocked","ip":ip}

@app.post("/admin/unblock/{ip}")
async def unblock_ip(ip: str):
    _tool_unblock_ip(ip)
    return {"status":"unblocked","ip":ip}

@app.post("/admin/flag/event/{event_id}")
async def flag_event(event_id: str):
    _tool_flag_event(event_id)
    return {"status":"flagged"}

@app.post("/admin/acknowledge/event/{event_id}")
async def ack_event(event_id: str):
    for evt in _events:
        if evt.id == event_id:
            evt.acknowledged = True
            return {"status":"acknowledged"}
    raise HTTPException(404)

@app.post("/admin/flag/session/{ip}")
async def flag_session(ip: str):
    if ip in _tarpit_sessions:
        _tarpit_sessions[ip].flagged = True
        return {"status":"flagged","ip":ip}
    raise HTTPException(404)

@app.post("/admin/set_threshold")
async def set_threshold(request: Request):
    body = await request.json()
    result = _tool_adjust_threshold(body.get("threshold",""), body.get("value",55))
    return {"status": result}

@app.post("/monitor/reset")
async def reset_state():
    global _state, _scan_state, _rotation_mode_until
    _request_logs.clear(); _events.clear(); _agent_messages.clear()
    _tarpit_sessions.clear(); _attacker_intel.clear(); _discovered.clear()
    _ioc_list.clear(); _alerts.clear(); _ip_req_times.clear()
    _rotation_mode_until = 0.0
    rl.reset()
    for ep in _bait_endpoints.values():
        ep.hit_count=0; ep.last_hit=None; ep.last_ip=None; ep.threat_hits=0; ep.status="clean"
    threat_scoring.reset()
    council.reset_histories()
    _thresholds.update({"elevated":25.0,"deception":55.0,"critical":80.0})
    _state = SystemState(); _scan_state = ScanState()
    return {"status":"reset complete"}


# ════════════════════════════════════════════════════════════════════════════════
# DASHBOARD — served at /dashboard, SSE stream at /stream
# ════════════════════════════════════════════════════════════════════════════════
import asyncio as _asyncio, json as _json
from fastapi.responses import HTMLResponse as _HTMLResponse, StreamingResponse as _StreamingResponse
from pathlib import Path as _Path

@app.get("/dashboard", response_class=_HTMLResponse)
async def serve_dashboard():
    p = _Path(__file__).parent.parent / "dashboard" / "index.html"
    if p.exists():
        return _HTMLResponse(
            p.read_text(encoding="utf-8"),
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Pragma": "no-cache",
                "Expires": "0",
            }
        )
    return _HTMLResponse("<h1>dashboard/index.html not found</h1>", status_code=404)

@app.get("/stream")
async def sse_stream(request: Request):
    """Server-Sent Events — pushes full state snapshot ~every second."""
    async def _generate():
        while True:
            if await request.is_disconnected():
                break
            try:
                now_t = time.time()
                payload = {
                    "state":      {**_state.model_dump(),
                                   "blocked_ips": list(_blocked_ips),
                                   "thresholds":  dict(_thresholds),
                                   "rotation_mode": now_t < _rotation_mode_until,
                                   "rotation_mode_secs_left": max(0, round(_rotation_mode_until - now_t, 1))},
                    "events":     [e.model_dump() for e in list(_events)[:50]],
                    "sessions":   [s.model_dump() for s in _tarpit_sessions.values()],
                    "messages":   [m.model_dump() for m in list(_agent_messages)[:30]],
                    "intel":      [i.model_dump() for i in _attacker_intel.values()],
                    "bait_eps":   [e.model_dump() for e in _bait_endpoints.values()],
                    "discovered": [e.model_dump() for e in _discovered.values()],
                    "scan":       _scan_state.model_dump(),
                    "actions":    council.get_action_log()[:30],
                    "iocs":       _ioc_list[-30:],
                    "alerts":     list(_alerts)[:20],
                    "logs":       [r.model_dump() for r in list(_request_logs)[:30]],
                }
                yield f"data: {_json.dumps(payload)}\n\n"
            except Exception:
                pass
            await _asyncio.sleep(0.8)
    return _StreamingResponse(_generate(),
        media_type="text/event-stream",
        headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no",
                 "Access-Control-Allow-Origin":"*"})


# ════════════════════════════════════════════════════════════════════════════════
# CATCH-ALL  (must be last — matches everything not claimed above)
# ════════════════════════════════════════════════════════════════════════════════
@app.api_route("/{path_params:path}", methods=["GET","POST","PUT","DELETE"])
async def catch_all(path_params: str, request: Request):
    ip = _get_ip(request); ua = request.headers.get("user-agent","")
    try: body_str = (await request.body()).decode("utf-8",errors="replace")
    except: body_str = ""
    path = f"/{path_params}"
    log = _process_request(ip, request.method, path, body_str, ua)
    if log.response_served == "blocked": raise HTTPException(404)
    if log.response_served in ("fake","tarpit"): return dec_engine.fake_admin_dashboard()
    raise HTTPException(404)
