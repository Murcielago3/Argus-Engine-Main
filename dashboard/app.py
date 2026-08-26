"""
dashboard/app.py  —  Project Argus v3  —  Agentic Threat Operations Center

Four tabs:
  OPS       — live threat gauge, security council feed, events, tarpit sessions
  AGENTS    — agent reasoning log, action log, IOC list, alerts, threshold controls
  INTEL     — per-IP attacker dossiers with LLM profiles
  ENDPOINTS — discovered real endpoints + bait traps
"""
import time
import requests
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

DEFAULT_API = "http://localhost:8000"
POLL_SECS   = 2

st.set_page_config(page_title="ARGUS // THREAT OPS", page_icon="⬡",
                   layout="wide", initial_sidebar_state="collapsed")

# ── DESIGN SYSTEM ──────────────────────────────────────────────────────────────
st.markdown("""
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Barlow+Condensed:wght@300;400;600;700;900&family=Barlow:wght@300;400&display=swap" rel="stylesheet">
<style>
:root {
  --bg0:#050608;--bg1:#0a0c0f;--bg2:#0f1215;--bg3:#161b22;
  --border:#1e2530;--border-hi:#2a3545;
  --amber:#e8a020;--amber-lo:rgba(232,160,32,0.12);
  --red:#e63946;  --red-lo:rgba(230,57,70,0.12);
  --green:#2dc653;--green-lo:rgba(45,198,83,0.10);
  --blue:#4895ef; --blue-lo:rgba(72,149,239,0.12);
  --cyan:#00b4d8; --cyan-lo:rgba(0,180,216,0.10);
  --purple:#9b5de5;--purple-lo:rgba(155,93,229,0.12);
  --dim:#4a5568;--text:#c8d0dc;
  --mono:'Share Tech Mono',monospace;
  --sans:'Barlow Condensed',sans-serif;
  --body:'Barlow',sans-serif;
}
*{box-sizing:border-box;}
html,body,.stApp{background:var(--bg0)!important;color:var(--text);}
.stApp{font-family:var(--body);}
#MainMenu,footer,header{display:none!important;}
.block-container{padding:0!important;max-width:100%!important;}
[data-testid="stStatusWidget"]{opacity:0!important;}
section[data-testid="stSidebar"]{display:none!important;}
h1,h2,h3,h4{font-family:var(--sans)!important;letter-spacing:.08em;text-transform:uppercase;margin:0;}

/* Pulse */
.dot{width:7px;height:7px;border-radius:50%;display:inline-block;margin-right:5px;
  animation:blink 1.4s ease-in-out infinite;}
.dot.g{background:var(--green);}.dot.r{background:var(--red);}
.dot.a{background:var(--amber);}.dot.b{background:var(--blue);}
.dot.p{background:var(--purple);}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.2}}

/* Topbar */
.argus-logo{font-family:var(--sans);font-weight:900;font-size:1.3rem;
  letter-spacing:.18em;color:var(--amber);display:flex;align-items:center;gap:8px;}
.online{color:var(--green);font-family:var(--mono);font-size:.7rem;}
.offline{color:var(--red);font-family:var(--mono);font-size:.7rem;}

/* KPI strip */
.kpi-grid{display:grid;gap:1px;background:var(--border);border-bottom:1px solid var(--border);}
.kpi-cell{background:var(--bg1);padding:11px 16px;display:flex;flex-direction:column;gap:3px;}
.kpi-label{font-family:var(--mono);font-size:.58rem;color:var(--dim);text-transform:uppercase;letter-spacing:.14em;}
.kpi-value{font-family:var(--sans);font-weight:700;font-size:1.7rem;line-height:1;color:var(--text);}
.kpi-value.danger{color:var(--red);}.kpi-value.warning{color:var(--amber);}.kpi-value.safe{color:var(--green);}
.kpi-value.cyan{color:var(--cyan);}.kpi-value.purple{color:var(--purple);}
.kpi-sub{font-family:var(--mono);font-size:.58rem;color:var(--dim);}

/* Mode badge */
.mode-badge{display:inline-flex;align-items:center;gap:6px;font-family:var(--sans);
  font-weight:700;font-size:.9rem;letter-spacing:.12em;padding:3px 10px;border-radius:2px;}
.mode-normal{color:var(--green);background:var(--green-lo);border:1px solid var(--green);}
.mode-elevated{color:var(--amber);background:var(--amber-lo);border:1px solid var(--amber);}
.mode-deception{color:var(--red);background:var(--red-lo);border:1px solid var(--red);}
.mode-critical{color:var(--red);background:var(--red-lo);border:1px solid var(--red);animation:blink .8s infinite;}

/* Panel */
.panel{background:var(--bg1);border:1px solid var(--border);}
.panel-hdr{display:flex;align-items:center;justify-content:space-between;
  padding:8px 14px;border-bottom:1px solid var(--border);background:var(--bg2);}
.panel-title{font-family:var(--sans);font-weight:700;font-size:.7rem;
  letter-spacing:.18em;color:var(--dim);text-transform:uppercase;}
.panel-body{padding:10px 14px;}

/* Agent message rows */
.agent-row{display:grid;grid-template-columns:90px 1fr auto;gap:8px;align-items:start;
  padding:7px 10px;border-left:3px solid;font-family:var(--mono);font-size:.7rem;
  line-height:1.5;margin-bottom:3px;}
.agent-detection{border-color:var(--blue);background:var(--blue-lo);}
.agent-strategy{border-color:var(--amber);background:var(--amber-lo);}
.agent-deception{border-color:var(--red);background:var(--red-lo);}
.agent-analyst{border-color:var(--green);background:var(--green-lo);}
.agent-tag{font-weight:bold;font-size:.62rem;letter-spacing:.1em;text-transform:uppercase;}
.agent-time{color:var(--dim);font-size:.6rem;white-space:nowrap;}
.decision-badge{font-family:var(--mono);font-size:.58rem;padding:1px 5px;
  border-radius:2px;margin-left:6px;}
.dec-BLOCK{background:var(--red-lo);color:var(--red);border:1px solid var(--red);}
.dec-TARPIT,.dec-DECEIVE{background:var(--amber-lo);color:var(--amber);border:1px solid var(--amber);}
.dec-ESCALATE{background:var(--blue-lo);color:var(--blue);border:1px solid var(--blue);}
.dec-MONITOR,.dec-WATCH,.dec-STAND_DOWN{background:var(--bg3);color:var(--dim);border:1px solid var(--border);}

/* Action log rows */
.action-row{display:grid;grid-template-columns:68px 80px 120px 1fr;gap:8px;align-items:start;
  padding:5px 10px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.68rem;}
.action-row:hover{background:var(--bg3);}
.tool-badge{font-family:var(--sans);font-weight:700;font-size:.6rem;letter-spacing:.1em;
  padding:1px 6px;text-transform:uppercase;}
.tool-block_ip,.tool-escalate_tarpit{color:var(--red);background:var(--red-lo);border:1px solid var(--red);}
.tool-set_mode,.tool-adjust_threshold{color:var(--amber);background:var(--amber-lo);border:1px solid var(--amber);}
.tool-log_ioc,.tool-request_intel{color:var(--cyan);background:var(--cyan-lo);border:1px solid var(--cyan);}
.tool-send_alert{color:var(--purple);background:var(--purple-lo);border:1px solid var(--purple);}
.tool-flag_event,.tool-unblock_ip{color:var(--dim);background:var(--bg3);border:1px solid var(--border);}

/* IOC rows */
.ioc-row{display:grid;grid-template-columns:68px 70px 1fr 60px;gap:8px;
  padding:5px 10px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.68rem;}
.ioc-row:hover{background:var(--bg3);}
.ioc-ip{color:var(--amber);}.ioc-ua{color:var(--blue);}
.ioc-payload{color:var(--red);}.ioc-path{color:var(--cyan);}

/* Alert rows */
.alert-row{display:flex;align-items:flex-start;gap:10px;padding:8px 12px;
  border-left:3px solid;margin-bottom:3px;font-family:var(--body);font-size:.75rem;line-height:1.5;}
.alert-critical{border-color:var(--red);background:var(--red-lo);}
.alert-warning{border-color:var(--amber);background:var(--amber-lo);}
.alert-info{border-color:var(--blue);background:var(--blue-lo);}
.alert-ts{font-family:var(--mono);font-size:.6rem;color:var(--dim);white-space:nowrap;margin-top:2px;}

/* Threshold control */
.threshold-card{background:var(--bg2);border:1px solid var(--border);padding:12px 14px;margin-bottom:8px;}
.threshold-name{font-family:var(--sans);font-weight:700;font-size:.8rem;
  letter-spacing:.14em;text-transform:uppercase;margin-bottom:8px;}
.threshold-name.elevated{color:var(--amber);}
.threshold-name.deception{color:var(--red);}
.threshold-name.critical{color:var(--red);animation:blink 1s infinite;}

/* Reasoning expander */
.reasoning-block{font-family:var(--body);font-size:.73rem;color:var(--dim);
  border-left:2px solid var(--border-hi);padding:6px 10px;line-height:1.6;
  background:var(--bg2);margin-top:4px;}

/* Events */
.evt-row{display:grid;grid-template-columns:68px 76px 106px 1fr;gap:8px;align-items:center;
  padding:5px 10px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.68rem;}
.evt-row:hover{background:var(--bg3);}
.sev-critical{color:var(--red);font-weight:bold;}.sev-high{color:var(--amber);font-weight:bold;}
.sev-medium{color:#d4a017;}.sev-low{color:var(--dim);}
.evt-flagged{border-left:2px solid var(--amber);}.evt-ack{opacity:.4;}

/* IP intel cards */
.ip-card{background:var(--bg2);border:1px solid var(--border);padding:12px;margin-bottom:8px;}
.ip-card.blocked{border-color:var(--red);opacity:.6;}.ip-card.flagged{border-color:var(--amber);}
.ip-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}
.ip-addr{font-family:var(--mono);font-size:.88rem;color:var(--amber);}
.ip-label{font-family:var(--sans);font-size:.6rem;letter-spacing:.1em;padding:2px 6px;
  background:var(--bg3);color:var(--dim);text-transform:uppercase;}
.ip-meta{font-family:var(--mono);font-size:.62rem;color:var(--dim);display:flex;flex-wrap:wrap;gap:10px;margin-bottom:6px;}
.ip-profile{font-family:var(--body);font-size:.73rem;color:var(--text);
  border-left:2px solid var(--amber);padding-left:8px;margin-top:6px;line-height:1.5;}
.threat-tag{display:inline-block;font-family:var(--mono);font-size:.6rem;padding:1px 5px;margin:2px;
  background:var(--red-lo);color:var(--red);border:1px solid var(--red);}

/* Tarpit row */
.tp-row{display:grid;grid-template-columns:24px 130px 110px 70px 70px 80px 1fr;gap:8px;align-items:center;
  padding:6px 10px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:.68rem;}
.tp-row:hover{background:var(--bg3);}
.tp-blocked{opacity:.4;}.tp-flagged{border-left:2px solid var(--amber);}

/* Narrative */
.narrative{background:var(--bg2);border-left:3px solid var(--amber);
  padding:12px 14px;font-family:var(--body);font-size:.8rem;line-height:1.7;color:var(--text);}

/* Endpoint cards */
.ep-discovered{background:var(--bg2);border:1px solid var(--cyan);padding:10px 12px;
  margin-bottom:5px;position:relative;}
.ep-discovered::before{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--cyan);}
.ep-discovered.under_attack{border-color:var(--red);box-shadow:0 0 12px rgba(230,57,70,.2);}
.ep-discovered.under_attack::before{background:var(--red);}
.ep-discovered.probed{border-color:var(--amber);}
.ep-discovered.probed::before{background:var(--amber);}
.ep-bait{background:var(--bg2);border:1px solid var(--border);padding:10px 12px;
  margin-bottom:5px;position:relative;}
.ep-bait::before{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--dim);}
.ep-bait.under_attack{border-color:var(--red);}.ep-bait.under_attack::before{background:var(--red);}
.ep-bait.probed{border-color:var(--amber);}.ep-bait.probed::before{background:var(--amber);}
.ep-path{font-family:var(--mono);font-size:.72rem;color:var(--text);word-break:break-all;margin-bottom:3px;}
.ep-method{font-family:var(--sans);font-size:.58rem;font-weight:700;letter-spacing:.1em;
  padding:1px 5px;margin-right:6px;background:var(--bg3);}
.ep-method.GET{color:var(--green);}.ep-method.POST{color:var(--amber);}
.ep-method.PUT{color:var(--blue);}.ep-method.DELETE{color:var(--red);}
.ep-meta{font-family:var(--mono);font-size:.62rem;color:var(--dim);margin-top:3px;}
.ep-source{font-family:var(--mono);font-size:.58rem;color:var(--cyan);
  background:var(--cyan-lo);padding:1px 5px;margin-left:4px;}
.ep-status-dot{position:absolute;top:8px;right:8px;width:7px;height:7px;border-radius:50%;}
.ep-status-dot.clean,.ep-status-dot.discovered{background:var(--green);}
.ep-status-dot.active{background:var(--cyan);animation:blink 2s infinite;}
.ep-status-dot.probed{background:var(--amber);animation:blink 1.5s infinite;}
.ep-status-dot.under_attack{background:var(--red);animation:blink .6s infinite;}
.section-hdr{font-family:var(--sans);font-weight:700;font-size:.78rem;letter-spacing:.2em;
  text-transform:uppercase;padding:10px 0 6px;display:flex;align-items:center;gap:10px;}
.section-hdr::after{content:'';flex:1;height:1px;background:var(--border);}
.section-hdr.target{color:var(--cyan);}.section-hdr.bait{color:var(--dim);}

/* Scan */
.scan-bar{background:var(--border);height:3px;border-radius:2px;overflow:hidden;margin:8px 0;}
.scan-bar-fill{height:100%;background:linear-gradient(90deg,var(--cyan),var(--blue));
  animation:scan-pulse 1.5s ease-in-out infinite;}
@keyframes scan-pulse{0%,100%{opacity:1}50%{opacity:.5}}

/* Connect */
.connect-logo{font-family:'Share Tech Mono';font-size:2.8rem;color:var(--amber);
  letter-spacing:.3em;text-align:center;}
.connect-sub{font-family:'Barlow Condensed';font-size:.82rem;letter-spacing:.38em;
  color:var(--dim);margin-top:2px;text-align:center;}

/* Buttons */
.stButton button{font-family:var(--sans)!important;font-weight:700!important;
  letter-spacing:.1em!important;text-transform:uppercase!important;font-size:.68rem!important;
  border-radius:2px!important;border:1px solid var(--border-hi)!important;
  background:var(--bg3)!important;color:var(--text)!important;transition:all .15s!important;}
.stButton button:hover{border-color:var(--amber)!important;color:var(--amber)!important;
  background:var(--amber-lo)!important;}
.btn-danger button{border-color:var(--red)!important;color:var(--red)!important;
  background:var(--red-lo)!important;}
.btn-danger button:hover{background:rgba(230,57,70,.25)!important;}
.btn-cyan button{border-color:var(--cyan)!important;color:var(--cyan)!important;
  background:var(--cyan-lo)!important;}
.btn-purple button{border-color:var(--purple)!important;color:var(--purple)!important;
  background:var(--purple-lo)!important;}

/* Input / slider */
.stTextInput input{background:var(--bg2)!important;border:1px solid var(--border-hi)!important;
  color:var(--text)!important;font-family:var(--mono)!important;font-size:.78rem!important;border-radius:2px!important;}
[data-testid="metric-container"]{display:none;}
.stSlider [data-baseweb="slider"]{padding:0!important;}
.stSlider label{font-family:var(--mono)!important;font-size:.65rem!important;color:var(--dim)!important;}
::-webkit-scrollbar{width:4px;height:4px;}
::-webkit-scrollbar-track{background:var(--bg0);}
::-webkit-scrollbar-thumb{background:var(--border-hi);border-radius:2px;}
.streamlit-expanderHeader{background:var(--bg2)!important;border:1px solid var(--border)!important;
  font-family:var(--sans)!important;letter-spacing:.1em!important;font-size:.72rem!important;}
</style>
""", unsafe_allow_html=True)

# ── Session state ──────────────────────────────────────────────────────────────
for k, v in [("api_base", DEFAULT_API), ("api_confirmed", False),
             ("target_url", ""), ("scan_triggered", False), ("active_tab", "ops")]:
    if k not in st.session_state:
        st.session_state[k] = v


# ── Helpers ────────────────────────────────────────────────────────────────────
def _api(ep, default=None):
    try:
        r = requests.get(f"{st.session_state.api_base}{ep}", timeout=3)
        r.raise_for_status()
        d = r.json()
        if default is not None and not isinstance(d, type(default)):
            return default
        return d
    except Exception:
        return default if default is not None else {}

def _post(ep, payload=None):
    try:
        return requests.post(f"{st.session_state.api_base}{ep}",
                             json=payload or {}, timeout=5).ok
    except Exception:
        return False

def _check(base):
    try: return requests.get(f"{base}/", timeout=3).status_code < 500
    except: return False

def _gauge(score):
    c = "#2dc653" if score < 25 else ("#e8a020" if score < 55 else "#e63946")
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score,
        number={"font": {"size": 42, "color": c, "family": "Share Tech Mono"}},
        gauge={
            "axis": {"range":[0,100],"tickcolor":"#2a3545","tickfont":{"color":"#4a5568","size":9}},
            "bar": {"color":c,"thickness":.18},
            "bgcolor":"#0a0c0f","bordercolor":"#1e2530","borderwidth":1,
            "steps":[{"range":[0,25],"color":"#0a130d"},{"range":[25,55],"color":"#141008"},
                     {"range":[55,80],"color":"#180a0b"},{"range":[80,100],"color":"#200506"}],
            "threshold":{"line":{"color":c,"width":2},"value":score},
        },
    ))
    fig.update_layout(height=190, margin=dict(l=14,r=14,t=6,b=6),
                      paper_bgcolor="#050608", font={"color":"#c8d0dc"})
    return fig

def _spark(logs):
    if not logs: return go.Figure()
    scores = [l.get("threat_score",0) for l in reversed(logs[:60])]
    last = scores[-1] if scores else 0
    c = "#e63946" if last >= 55 else "#e8a020" if last >= 25 else "#2dc653"
    r,g,b = int(c[1:3],16), int(c[3:5],16), int(c[5:7],16)
    fig = go.Figure(go.Scatter(
        x=list(range(len(scores))), y=scores, mode="lines",
        line=dict(color=c, width=1.5),
        fill="tozeroy", fillcolor=f"rgba({r},{g},{b},0.07)",
    ))
    fig.update_layout(height=95, margin=dict(l=0,r=0,t=0,b=0),
                      paper_bgcolor="#050608", plot_bgcolor="#0a0c0f",
                      xaxis=dict(showgrid=False,zeroline=False,showticklabels=False,showline=False),
                      yaxis=dict(range=[0,100],gridcolor="#0f1215",showticklabels=False,showline=False,zeroline=False),
                      showlegend=False)
    return fig

def _mode_html(mode):
    icons = {"normal":"🟢","elevated":"🟡","deception":"🔴","critical":"🚨"}
    return (f"<span class='mode-badge mode-{mode}'>"
            f"{icons.get(mode,'⚪')} {mode.upper()}</span>")

def _sev_html(s):
    return f"<span class='sev-{s}'>{s.upper()}</span>"

def _decision_badge(d):
    return f"<span class='decision-badge dec-{d}'>{d}</span>" if d else ""

def _tool_badge(t):
    css = t.replace("/","_").replace("-","_")
    return f"<span class='tool-badge tool-{css}'>{t}</span>"

def _method_badge(m):
    return f"<span class='ep-method {m}'>{m}</span>"

AGENT_COLORS = {
    "detection":"var(--blue)",
    "strategy":"var(--amber)",
    "deception":"var(--red)",
    "analyst":"var(--green)",
}
AGENT_NAMES = {
    "detection":"SENTINEL",
    "strategy":"ARCHON",
    "deception":"MIRAGE",
    "analyst":"ORACLE",
}
SOURCE_LABELS = {
    "openapi":"OpenAPI","html_crawl":"HTML Link","html_form":"HTML Form",
    "js_mine":"JS Source","robots_txt":"robots.txt","probe":"Path Probe",
}


# ════════════════════════════════════════════════════════════════════════════════
# CONNECT SCREEN
# ════════════════════════════════════════════════════════════════════════════════
def render_connect():
    _, col, _ = st.columns([1, 2, 1])
    with col:
        st.markdown("<div style='height:60px'></div>", unsafe_allow_html=True)
        st.markdown("<div class='connect-logo'>⬡ ARGUS</div>"
                    "<div class='connect-sub'>AGENTIC THREAT OPERATIONS CENTER</div>",
                    unsafe_allow_html=True)
        st.markdown("<div style='height:32px'></div>", unsafe_allow_html=True)

        st.markdown("<div class='panel'>"
                    "<div class='panel-hdr'><span class='panel-title'>Step 1 — Argus API</span></div>"
                    "<div class='panel-body'>", unsafe_allow_html=True)
        api_url = st.text_input("API URL", value=st.session_state.api_base,
                                placeholder="http://localhost:8000",
                                label_visibility="collapsed")
        st.markdown("</div>"
                    "<div class='panel-hdr' style='border-top:1px solid var(--border);'>"
                    "<span class='panel-title'>Step 2 — Target Website to Protect</span>"
                    "<span style='font-family:var(--mono);font-size:.6rem;color:var(--cyan);'>"
                    "scanned for real endpoints</span></div>"
                    "<div class='panel-body'>", unsafe_allow_html=True)
        target_url = st.text_input("Target URL", value=st.session_state.target_url,
                                   placeholder="https://your-site.netlify.app  (optional)",
                                   label_visibility="collapsed")
        st.markdown("</div></div>", unsafe_allow_html=True)

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("<div class='btn-cyan'>", unsafe_allow_html=True)
            if st.button("⬡  CONNECT + SCAN", use_container_width=True):
                clean = api_url.strip().rstrip("/")
                if not clean.startswith("http"):
                    st.error("URL must start with http://")
                else:
                    with st.spinner("Connecting…"):
                        ok = _check(clean)
                    if not ok:
                        st.error(f"Cannot reach {clean}")
                    else:
                        st.session_state.api_base       = clean
                        st.session_state.target_url     = target_url.strip().rstrip("/")
                        st.session_state.api_confirmed  = True
                        st.session_state.scan_triggered = False
                        st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)
        with c2:
            if st.button("LOCALHOST (quick)", use_container_width=True):
                st.session_state.api_base       = "http://localhost:8000"
                st.session_state.target_url     = ""
                st.session_state.api_confirmed  = True
                st.session_state.scan_triggered = True
                st.rerun()


# ════════════════════════════════════════════════════════════════════════════════
# STATIC SHELL
# ════════════════════════════════════════════════════════════════════════════════
def render_shell():
    is_live = _check(st.session_state.api_base)
    status  = (f"<span class='online'><span class='dot g'></span>CONNECTED · {st.session_state.api_base}</span>"
               if is_live else
               f"<span class='offline'><span class='dot r'></span>OFFLINE · {st.session_state.api_base}</span>")
    tgt = st.session_state.target_url
    tgt_html = (f"&nbsp;·&nbsp;<span style='font-family:var(--mono);font-size:.65rem;color:var(--cyan);'>"
                f"TARGET: {tgt}</span>") if tgt else ""

    cl, cs, ca = st.columns([2, 5, 3])
    with cl:
        st.markdown("<div class='argus-logo' style='padding:14px 0'>⬡ ARGUS</div>",
                    unsafe_allow_html=True)
    with cs:
        st.markdown(f"<div style='padding:14px 0'>{status}{tgt_html}</div>",
                    unsafe_allow_html=True)
    with ca:
        a1, a2, a3 = st.columns(3)
        with a1:
            if st.button("↺ RESET", use_container_width=True):
                _post("/monitor/reset")
                st.session_state.scan_triggered = False
                st.rerun()
        with a2:
            if st.button("⌀ DISCONNECT", use_container_width=True):
                st.session_state.api_confirmed = False
                st.rerun()
        with a3:
            tabs = ["OPS","AGENTS","INTEL","ENDPOINTS"]
            sel  = st.selectbox("", tabs, label_visibility="collapsed",
                                index=["ops","agents","intel","endpoints"].index(
                                    st.session_state.active_tab))
            st.session_state.active_tab = sel.lower()

    st.markdown("<div style='height:1px;background:var(--border);'></div>",
                unsafe_allow_html=True)


# ════════════════════════════════════════════════════════════════════════════════
# LIVE FRAGMENT
# ════════════════════════════════════════════════════════════════════════════════
@st.fragment(run_every=POLL_SECS)
def live_ops():
    # Trigger scan once on connect
    if not st.session_state.scan_triggered and st.session_state.target_url:
        _post("/admin/scan", {"target_url": st.session_state.target_url})
        st.session_state.scan_triggered = True

    # Fetch all data
    state      = _api("/monitor/state")
    logs       = _api("/monitor/logs", [])
    events     = _api("/monitor/events", [])
    sessions   = _api("/monitor/sessions", [])
    messages   = _api("/monitor/messages", [])
    intel      = _api("/monitor/intel", [])
    bait_eps   = _api("/monitor/bait_endpoints", [])
    discovered = _api("/monitor/discovered", [])
    scan_st    = _api("/monitor/scan_state")
    actions    = _api("/monitor/actions", [])
    iocs       = _api("/monitor/iocs", [])
    alerts     = _api("/monitor/alerts", [])
    thresholds = _api("/monitor/thresholds", {})

    score   = state.get("threat_score", 0)
    mode    = state.get("mode", "normal")
    blocked = set(state.get("blocked_ips", []))
    tw      = state.get("total_time_wasted", 0)
    tab     = st.session_state.active_tab

    sc = "danger" if score >= 55 else ("warning" if score >= 25 else "safe")
    tw_str = f"{tw:.0f}s" if tw < 120 else f"{tw/60:.1f}m"

    # ── KPI STRIP (6 cols) ────────────────────────────────────────────────────
    n_auto_actions = sum(1 for a in actions if a.get("tool") in
                         ("block_ip","escalate_tarpit","set_mode","adjust_threshold"))
    st.markdown(f"""
    <div class='kpi-grid' style='grid-template-columns:repeat(6,1fr)'>
      <div class='kpi-cell'>
        <div class='kpi-label'>Threat Score</div>
        <div class='kpi-value {sc}'>{score:.0f}<span style='font-size:.85rem;color:var(--dim)'>/100</span></div>
        <div class='kpi-sub'>global</div>
      </div>
      <div class='kpi-cell'>
        <div class='kpi-label'>Defence Mode</div>
        <div style='margin-top:4px'>{_mode_html(mode)}</div>
      </div>
      <div class='kpi-cell'>
        <div class='kpi-label'>Requests</div>
        <div class='kpi-value'>{state.get('total_requests',0)}</div>
        <div class='kpi-sub'>intercepted</div>
      </div>
      <div class='kpi-cell'>
        <div class='kpi-label'>Time Wasted</div>
        <div class='kpi-value {"warning" if tw>60 else "safe"}'>{tw_str}</div>
        <div class='kpi-sub'>attacker resources</div>
      </div>
      <div class='kpi-cell'>
        <div class='kpi-label'>Agent Actions</div>
        <div class='kpi-value purple'>{n_auto_actions}</div>
        <div class='kpi-sub'>{len(iocs)} IOCs · {len(alerts)} alerts</div>
      </div>
      <div class='kpi-cell'>
        <div class='kpi-label'>Blocked IPs</div>
        <div class='kpi-value {"danger" if blocked else "safe"}'>{len(blocked)}</div>
        <div class='kpi-sub'>{len(sessions)} tarpit sessions</div>
      </div>
    </div>
    """, unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB: OPS
    # ════════════════════════════════════════════════════════════════════════
    if tab == "ops":
        left, right = st.columns([5, 7])

        with left:
            # Gauge + sparkline + narrative
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>⬡ Threat Score</span>"
                        f"<span style='font-family:var(--mono);font-size:.6rem;color:var(--dim)'>{time.strftime('%H:%M:%S')}</span>"
                        "</div><div class='panel-body' style='padding:6px 10px'>",
                        unsafe_allow_html=True)
            st.plotly_chart(_gauge(score), use_container_width=True, key="gauge")
            st.plotly_chart(_spark(logs), use_container_width=True, key="spark")
            mb = state.get("total_fake_data_mb", 0)
            st.markdown(f"<div style='font-family:var(--mono);font-size:.63rem;color:var(--dim);padding:2px 0'>"
                        f"FAKE DATA SERVED &nbsp;<span style='color:var(--amber)'>{mb:.2f} MB</span></div>",
                        unsafe_allow_html=True)
            st.markdown("</div></div>", unsafe_allow_html=True)

            st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)
            narrative = state.get("attack_narrative","")
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>🔮 ORACLE Situation Report</span>"
                        "</div><div class='panel-body'>", unsafe_allow_html=True)
            if narrative and "nominal" not in narrative.lower():
                st.markdown(f"<div class='narrative'>{narrative}</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);padding:6px 0'>"
                            "SYSTEM NOMINAL — AGENTS STANDING BY</div>", unsafe_allow_html=True)
            st.markdown("</div></div>", unsafe_allow_html=True)

        with right:
            # Security council feed
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>🏛️ Security Council</span>"
                        f"<span style='font-family:var(--mono);font-size:.6rem;color:var(--dim)'>{len(messages)} msgs</span>"
                        "</div><div class='panel-body' style='padding:6px 8px'>",
                        unsafe_allow_html=True)
            if messages:
                rows = []
                for m in messages[:18]:
                    agent = m.get("agent","")
                    name  = AGENT_NAMES.get(agent, agent.upper())
                    text  = m.get("message","")
                    ts_   = m.get("timestamp","")
                    dec   = m.get("decision","")
                    agent_color = AGENT_COLORS.get(agent, "var(--dim)")
                    rows.append(
                        f"<div class='agent-row agent-{agent}'>"
                        f"<span class='agent-tag' style='color:{agent_color}'"
                        f">{name}</span>"
                        f"<span style='font-size:.7rem;color:var(--text)'>{text}"
                        f"{_decision_badge(dec)}</span>"
                        f"<span class='agent-time'>{ts_}</span></div>"
                    )
                st.markdown("".join(rows), unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                            "padding:14px;text-align:center'>AGENTS STANDING BY</div>",
                            unsafe_allow_html=True)
            st.markdown("</div></div>", unsafe_allow_html=True)

            st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)

            # Events
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>📋 Security Events</span></div>",
                        unsafe_allow_html=True)
            if events:
                st.markdown("<div class='evt-row' style='color:var(--dim);font-size:.58rem;"
                            "letter-spacing:.1em;border-bottom:1px solid var(--border-hi)'>"
                            "<span>TIME</span><span>SEV</span><span>TYPE</span>"
                            "<span>DESCRIPTION</span></div>", unsafe_allow_html=True)
                for evt in events[:10]:
                    eid  = evt.get("id",""); sev = evt.get("severity","low")
                    etype= evt.get("event_type",""); desc = evt.get("description","")
                    ts_  = evt.get("timestamp",""); ip_  = evt.get("ip","")
                    flg  = evt.get("flagged",False); ack  = evt.get("acknowledged",False)
                    st.markdown(
                        f"<div class='evt-row {'evt-flagged' if flg else ''} {'evt-ack' if ack else ''}'>"
                        f"<span style='color:var(--dim)'>{ts_}</span>{_sev_html(sev)}"
                        f"<span style='color:var(--blue)'>{etype}</span>"
                        f"<span>{desc[:55]}</span></div>", unsafe_allow_html=True)
                    if not ack:
                        cf, ca2, cb = st.columns([1,1,1])
                        with cf:
                            if not flg and st.button("⚑ Flag", key=f"flg_{eid}", use_container_width=True):
                                _post(f"/admin/flag/event/{eid}")
                        with ca2:
                            if st.button("✓ Ack", key=f"ack_{eid}", use_container_width=True):
                                _post(f"/admin/acknowledge/event/{eid}")
                        with cb:
                            if ip_ and ip_ not in blocked:
                                st.markdown("<div class='btn-danger'>", unsafe_allow_html=True)
                                if st.button("⊘ Block", key=f"blke_{eid}", use_container_width=True):
                                    _post(f"/admin/block/{ip_}")
                                st.markdown("</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                            "padding:12px;text-align:center'>NO EVENTS</div>", unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

        # Tarpit sessions
        st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-hdr'>"
                    "<span class='panel-title'>🕳️ Active Tarpit Sessions</span>"
                    f"<span style='font-family:var(--mono);font-size:.62rem;color:var(--dim)'>"
                    f"{len(sessions)} sessions</span></div>", unsafe_allow_html=True)
        if sessions:
            st.markdown("<div class='tp-row' style='color:var(--dim);font-size:.58rem;"
                        "letter-spacing:.1em;border-bottom:1px solid var(--border-hi)'>"
                        "<span></span><span>IP</span><span>ATTACKER</span>"
                        "<span>REQS</span><span>FAKE MB</span><span>TIME</span>"
                        "<span>ACTIONS</span></div>", unsafe_allow_html=True)
            for s in sessions:
                ip_  = s.get("ip",""); name = s.get("attacker_name","")
                reqs = s.get("requests_count",0); mb_ = s.get("fake_data_served_mb",0)
                tw_s = s.get("time_wasted_seconds",0)
                blk  = ip_ in blocked; flg = s.get("flagged",False)
                tw_f = f"{tw_s:.0f}s" if tw_s < 120 else f"{tw_s/60:.1f}m"
                dot  = "🔴" if blk else ("🟡" if flg else "🟢")
                rc   = "tp-blocked" if blk else ("tp-flagged" if flg else "")
                st.markdown(
                    f"<div class='tp-row {rc}'><span>{dot}</span>"
                    f"<span style='color:var(--amber)'>{ip_}</span><span>{name}</span>"
                    f"<span>{reqs}</span><span style='color:var(--red)'>{mb_:.2f}</span>"
                    f"<span style='color:var(--amber)'>{tw_f}</span><span></span></div>",
                    unsafe_allow_html=True)
                if not blk:
                    cx, cy, _ = st.columns([1,1,2])
                    with cx:
                        if not flg and st.button("⚑ Flag", key=f"flgs_{ip_}", use_container_width=True):
                            _post(f"/admin/flag/session/{ip_}")
                    with cy:
                        st.markdown("<div class='btn-danger'>", unsafe_allow_html=True)
                        if st.button("⊘ BLOCK", key=f"blk_{ip_}", use_container_width=True):
                            _post(f"/admin/block/{ip_}")
                        st.markdown("</div>", unsafe_allow_html=True)
                else:
                    _, cu, _ = st.columns([1,1,1])
                    with cu:
                        if st.button("↺ Unblock", key=f"ublk_{ip_}", use_container_width=True):
                            _post(f"/admin/unblock/{ip_}")
        else:
            st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                        "padding:12px;text-align:center'>NO ACTIVE SESSIONS</div>",
                        unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB: AGENTS
    # ════════════════════════════════════════════════════════════════════════
    elif tab == "agents":
        st.markdown("<div style='padding:14px'>", unsafe_allow_html=True)

        # Agent roster cards
        agent_defs = [
            ("detection","SENTINEL","🔍","var(--blue)","Detects attack patterns, fingerprints IPs, logs IOCs"),
            ("strategy","ARCHON","🧠","var(--amber)","Commands defensive posture, adjusts thresholds and modes"),
            ("deception","MIRAGE","🎭","var(--red)","Crafts deception strategy, escalates to tarpit"),
            ("analyst","ORACLE","🔮","var(--green)","Synthesises situation, writes narratives, sends alerts"),
        ]
        # Count actions per agent
        action_counts = {}
        for a in actions:
            ag = a.get("agent",""); action_counts[ag] = action_counts.get(ag,0) + 1
        # Most recent message per agent
        last_msg = {}
        for m in reversed(messages):
            ag = m.get("agent","")
            if ag not in last_msg:
                last_msg[ag] = m

        cols = st.columns(4)
        for i, (key, name, icon, color, desc) in enumerate(agent_defs):
            lm = last_msg.get(key,{})
            n_actions = action_counts.get(key,0)
            with cols[i]:
                st.markdown(f"""
                <div style='background:var(--bg2);border:1px solid var(--border);
                            border-top:3px solid {color};padding:12px;margin-bottom:12px;'>
                  <div style='font-family:var(--sans);font-weight:900;font-size:1.1rem;
                              letter-spacing:.15em;color:{color};margin-bottom:4px;'>
                    {icon} {name}</div>
                  <div style='font-family:var(--body);font-size:.7rem;color:var(--dim);margin-bottom:10px;'>
                    {desc}</div>
                  <div style='font-family:var(--mono);font-size:.62rem;color:var(--dim);'>
                    ACTIONS TAKEN &nbsp;<span style='color:{color};font-size:.85rem;font-weight:bold'>{n_actions}</span>
                  </div>
                  {"<div style='font-family:var(--body);font-size:.7rem;color:var(--text);margin-top:8px;border-left:2px solid " + color + ";padding-left:8px;line-height:1.5'>" + lm.get("message","—") + "</div>" if lm else ""}
                </div>
                """, unsafe_allow_html=True)

        st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)

        col_left, col_right = st.columns([5, 4])

        with col_left:
            # ── Action log ────────────────────────────────────────────────
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>⚙ Agent Action Log</span>"
                        f"<span style='font-family:var(--mono);font-size:.6rem;color:var(--purple)'>"
                        f"{len(actions)} total</span>"
                        "</div>", unsafe_allow_html=True)
            if actions:
                st.markdown("<div class='action-row' style='color:var(--dim);font-size:.58rem;"
                            "letter-spacing:.1em;border-bottom:1px solid var(--border-hi)'>"
                            "<span>TIME</span><span>AGENT</span><span>TOOL</span>"
                            "<span>RESULT</span></div>", unsafe_allow_html=True)
                for a in actions[:25]:
                    ag     = a.get("agent",""); tool = a.get("tool","")
                    ts_    = a.get("timestamp",""); result = a.get("result","")
                    args   = a.get("args",{}); ctx = a.get("context","")
                    name   = AGENT_NAMES.get(ag, ag.upper())
                    color  = AGENT_COLORS.get(ag,"var(--dim)")
                    st.markdown(
                        f"<div class='action-row'>"
                        f"<span style='color:var(--dim)'>{ts_}</span>"
                        f"<span style='color:{color};font-family:var(--mono);font-size:.65rem'>{name}</span>"
                        f"{_tool_badge(tool)}"
                        f"<span style='font-family:var(--mono);font-size:.65rem;color:var(--text)'>"
                        f"{result[:55]}</span></div>", unsafe_allow_html=True)
                    # Show args as tooltip-style sub-row
                    if args:
                        args_str = "  ".join(f"{k}={v}" for k,v in args.items())
                        st.markdown(
                            f"<div style='font-family:var(--mono);font-size:.6rem;color:var(--dim);"
                            f"padding:0 10px 4px 10px;'>↳ {args_str}</div>",
                            unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                            "padding:14px;text-align:center'>NO AGENT ACTIONS YET</div>",
                            unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

        with col_right:
            # ── Alerts ────────────────────────────────────────────────────
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>🚨 Agent Alerts</span>"
                        f"<span style='font-family:var(--mono);font-size:.6rem;color:var(--purple)'>"
                        f"{len(alerts)} total</span></div>"
                        "<div class='panel-body' style='padding:8px'>",
                        unsafe_allow_html=True)
            if alerts:
                for al in alerts[:8]:
                    level   = al.get("level","info")
                    msg     = al.get("message","")
                    ts_     = al.get("timestamp","")
                    src     = al.get("source","agent")
                    st.markdown(
                        f"<div class='alert-row alert-{level}'>"
                        f"<div><div style='font-weight:600;color:var(--text)'>{msg}</div>"
                        f"<div class='alert-ts'>{src.upper()} · {ts_}</div></div>"
                        f"</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                            "padding:8px 0;text-align:center'>NO ALERTS</div>",
                            unsafe_allow_html=True)
            st.markdown("</div></div>", unsafe_allow_html=True)

            st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

            # ── IOC List ──────────────────────────────────────────────────
            st.markdown("<div class='panel'><div class='panel-hdr'>"
                        "<span class='panel-title'>🎯 IOC List</span>"
                        f"<span style='font-family:var(--mono);font-size:.6rem;color:var(--cyan)'>"
                        f"{len(iocs)} indicators</span></div>",
                        unsafe_allow_html=True)
            if iocs:
                st.markdown("<div class='ioc-row' style='color:var(--dim);font-size:.58rem;"
                            "letter-spacing:.1em;border-bottom:1px solid var(--border-hi)'>"
                            "<span>TIME</span><span>TYPE</span><span>INDICATOR</span>"
                            "<span>SOURCE</span></div>", unsafe_allow_html=True)
                for ioc in iocs[-15:]:
                    ts_  = ioc.get("timestamp",""); typ = ioc.get("type","ip")
                    val  = ioc.get("ioc",""); src = ioc.get("source","agent")
                    css  = f"ioc-{typ}" if typ in ("ip","ua","payload","path") else ""
                    st.markdown(
                        f"<div class='ioc-row'>"
                        f"<span style='color:var(--dim)'>{ts_}</span>"
                        f"<span style='color:var(--cyan)'>{typ}</span>"
                        f"<span class='{css}'>{val[:50]}</span>"
                        f"<span style='color:var(--dim)'>{src}</span></div>",
                        unsafe_allow_html=True)
            else:
                st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                            "padding:12px;text-align:center'>NO IOCs LOGGED</div>",
                            unsafe_allow_html=True)
            st.markdown("</div>", unsafe_allow_html=True)

        # ── Threshold controls ─────────────────────────────────────────────
        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        st.markdown("<div class='panel'><div class='panel-hdr'>"
                    "<span class='panel-title'>⚖ Dynamic Thresholds</span>"
                    "<span style='font-family:var(--mono);font-size:.62rem;color:var(--dim)'>"
                    "Agents can adjust these automatically · you can override manually</span>"
                    "</div><div class='panel-body'>", unsafe_allow_html=True)

        tc1, tc2, tc3 = st.columns(3)
        threshold_defs = [
            ("elevated",  tc1, "var(--amber)", "🟡 ELEVATED threshold",  0,  90),
            ("deception", tc2, "var(--red)",   "🔴 DECEPTION threshold", 0,  95),
            ("critical",  tc3, "var(--red)",   "🚨 CRITICAL threshold",  0, 100),
        ]
        for key, col, color, label, mn, mx in threshold_defs:
            current = thresholds.get(key, {"elevated":25,"deception":55,"critical":80}[key])
            with col:
                st.markdown(f"<div style='font-family:var(--sans);font-weight:700;font-size:.75rem;"
                            f"letter-spacing:.14em;text-transform:uppercase;color:{color};"
                            f"margin-bottom:4px'>{label}</div>", unsafe_allow_html=True)
                st.markdown(f"<div style='font-family:var(--mono);font-size:1.4rem;font-weight:bold;"
                            f"color:{color};margin-bottom:4px'>{current:.0f}</div>",
                            unsafe_allow_html=True)
                new_val = st.slider(f" ", mn, mx, int(current),
                                    key=f"thr_{key}", label_visibility="collapsed")
                if new_val != int(current):
                    st.markdown("<div class='btn-cyan'>", unsafe_allow_html=True)
                    if st.button(f"Apply {key}", key=f"apply_{key}", use_container_width=True):
                        _post("/admin/set_threshold", {"threshold": key, "value": new_val})
                    st.markdown("</div>", unsafe_allow_html=True)

        st.markdown("</div></div>", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB: INTEL
    # ════════════════════════════════════════════════════════════════════════
    elif tab == "intel":
        st.markdown("<div style='padding:14px'>", unsafe_allow_html=True)
        if not intel:
            st.markdown("<div style='font-family:var(--mono);font-size:.78rem;color:var(--dim);"
                        "text-align:center;padding:50px'>NO ATTACKER INTEL YET</div>",
                        unsafe_allow_html=True)
        else:
            icols = st.columns(2)
            for i, att in enumerate(intel):
                ip_     = att.get("ip",""); blk = ip_ in blocked
                first   = att.get("first_seen",""); last = att.get("last_seen","")
                paths   = att.get("paths_probed",[]); payloads = att.get("payloads",[])
                thr     = att.get("threat_types",[]); n_reqs = att.get("total_requests",0)
                host    = att.get("hostname",""); tool = att.get("tool_fingerprint","")
                profile = att.get("llm_profile",""); risk = att.get("risk_label","unknown")
                tags    = "".join(f"<span class='threat-tag'>{t}</span>" for t in thr)
                with icols[i % 2]:
                    st.markdown(f"""
                    <div class='ip-card {"blocked" if blk else ""}'>
                      <div class='ip-hdr'>
                        <span class='ip-addr'>{ip_}</span>
                        <span class='ip-label'>{risk.upper()}</span>
                      </div>
                      <div class='ip-meta'>
                        <span>REQS <b style='color:var(--text)'>{n_reqs}</b></span>
                        <span>FIRST <b style='color:var(--text)'>{first[11:] if first else "-"}</b></span>
                        <span>LAST <b style='color:var(--text)'>{last[11:] if last else "-"}</b></span>
                        {"<span>HOST <b style='color:var(--text)'>" + host + "</b></span>" if host else ""}
                        {"<span>TOOL <b style='color:var(--amber)'>" + tool + "</b></span>" if tool else ""}
                      </div>
                      <div style='margin-bottom:5px'>{tags}</div>
                      {"<div class='ip-profile'>" + profile + "</div>" if profile else ""}
                    </div>""", unsafe_allow_html=True)
                    with st.expander(f"  Paths probed ({len(paths)})", expanded=False):
                        st.markdown("".join(
                            f"<div style='font-family:var(--mono);font-size:.66rem;color:var(--text);"
                            f"padding:2px 0;border-bottom:1px solid var(--border)'>{p}</div>"
                            for p in paths[:30]), unsafe_allow_html=True)
                    if payloads:
                        with st.expander(f"  Payloads ({len(payloads)})", expanded=False):
                            for pl in payloads[:10]:
                                st.markdown(
                                    f"<div style='font-family:var(--mono);font-size:.65rem;"
                                    f"color:var(--red);background:var(--red-lo);padding:4px 8px;"
                                    f"margin:2px 0;border-left:2px solid var(--red)'>{pl[:150]}</div>",
                                    unsafe_allow_html=True)
                    if not blk:
                        st.markdown("<div class='btn-danger'>", unsafe_allow_html=True)
                        if st.button(f"⊘ BLOCK {ip_}", key=f"blki_{ip_}", use_container_width=True):
                            _post(f"/admin/block/{ip_}")
                        st.markdown("</div>", unsafe_allow_html=True)
                    else:
                        if st.button(f"↺ Unblock {ip_}", key=f"ublki_{ip_}", use_container_width=True):
                            _post(f"/admin/unblock/{ip_}")
        st.markdown("</div>", unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    # TAB: ENDPOINTS
    # ════════════════════════════════════════════════════════════════════════
    elif tab == "endpoints":
        st.markdown("<div style='padding:14px'>", unsafe_allow_html=True)

        scan_status  = scan_st.get("status","idle")
        scan_phase   = scan_st.get("phase","")
        scan_count   = scan_st.get("endpoints_found",0)
        scan_tgt_url = scan_st.get("target_url","")
        scan_err     = scan_st.get("error","")

        if scan_status == "scanning":
            phase_label = {"openapi":"OpenAPI spec","html":"HTML crawl","js":"JS mining",
                           "robots":"robots.txt","probe":"Path probing","done":"Finalising"}.get(scan_phase, scan_phase)
            st.markdown(f"""
            <div style='background:var(--cyan-lo);border:1px solid var(--cyan);padding:10px 14px;
                        margin-bottom:12px;'>
              <span class='dot b'></span>
              <span style='font-family:var(--sans);font-weight:700;font-size:.8rem;color:var(--cyan);
                           letter-spacing:.12em'>SCANNING {scan_tgt_url}</span>
              <div style='font-family:var(--mono);font-size:.65rem;color:var(--dim);margin-top:3px'>
                Phase: <span style='color:var(--cyan)'>{phase_label}</span>
                &nbsp;·&nbsp; Found: <b style='color:var(--cyan)'>{scan_count}</b>
              </div>
              <div class='scan-bar'><div class='scan-bar-fill'></div></div>
            </div>""", unsafe_allow_html=True)
        elif scan_status == "done" and scan_tgt_url:
            st.markdown(f"""
            <div style='background:var(--green-lo);border:1px solid var(--green);padding:8px 14px;
                        margin-bottom:12px;font-family:var(--mono);font-size:.68rem;color:var(--green);
                        display:flex;align-items:center;gap:12px'>
              <span class='dot g'></span>
              SCAN COMPLETE · {scan_tgt_url} · <b>{scan_count}</b> endpoints
            </div>""", unsafe_allow_html=True)
            c1, _ = st.columns([1, 5])
            with c1:
                st.markdown("<div class='btn-cyan'>", unsafe_allow_html=True)
                if st.button("↺ Re-scan", use_container_width=True):
                    _post("/admin/scan", {"target_url": scan_tgt_url or st.session_state.target_url})
                st.markdown("</div>", unsafe_allow_html=True)
        elif scan_status == "error":
            st.markdown(f"<div style='background:var(--red-lo);border:1px solid var(--red);"
                        f"padding:8px 14px;margin-bottom:12px;font-family:var(--mono);"
                        f"font-size:.68rem;color:var(--red)'>SCAN ERROR: {scan_err}</div>",
                        unsafe_allow_html=True)
        elif not st.session_state.target_url:
            st.markdown("""<div style='background:var(--bg2);border:1px dashed var(--border-hi);
                        padding:14px;margin-bottom:12px;font-family:var(--mono);font-size:.7rem;
                        color:var(--dim);text-align:center'>
              No target URL configured. Disconnect and reconnect with a target URL.
            </div>""", unsafe_allow_html=True)

        # Stats
        n_d_atk = sum(1 for e in discovered if e.get("status")=="under_attack")
        n_d_prb = sum(1 for e in discovered if e.get("status")=="probed")
        n_b_atk = sum(1 for e in bait_eps   if e.get("status")=="under_attack")
        st.markdown(f"""
        <div class='kpi-grid' style='grid-template-columns:repeat(4,1fr);margin-bottom:12px'>
          <div class='kpi-cell'><div class='kpi-label'>Your Endpoints</div>
            <div class='kpi-value cyan'>{len(discovered)}</div>
            <div class='kpi-sub'>discovered</div></div>
          <div class='kpi-cell'><div class='kpi-label'>Under Attack</div>
            <div class='kpi-value {"danger" if n_d_atk else "safe"}'>{n_d_atk}</div>
            <div class='kpi-sub'>target endpoints</div></div>
          <div class='kpi-cell'><div class='kpi-label'>Probed</div>
            <div class='kpi-value {"warning" if n_d_prb else "safe"}'>{n_d_prb}</div>
            <div class='kpi-sub'>target endpoints</div></div>
          <div class='kpi-cell'><div class='kpi-label'>Bait Traps Hit</div>
            <div class='kpi-value {"danger" if n_b_atk else "safe"}'>{n_b_atk}</div>
            <div class='kpi-sub'>of {len(bait_eps)} bait paths</div></div>
        </div>""", unsafe_allow_html=True)

        ec1, ec2 = st.columns(2)
        order_d = {"under_attack":0,"probed":1,"active":2,"discovered":3}
        order_b = {"under_attack":0,"probed":1,"clean":2}

        with ec1:
            st.markdown("<div class='section-hdr target'>🔵 Your Site's Endpoints</div>",
                        unsafe_allow_html=True)
            if not discovered:
                if scan_status == "scanning":
                    st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--cyan);"
                                "padding:10px 0'>Scanning in progress…</div>", unsafe_allow_html=True)
                else:
                    st.markdown("<div style='font-family:var(--mono);font-size:.68rem;color:var(--dim);"
                                "padding:10px 0'>No endpoints discovered yet.</div>",
                                unsafe_allow_html=True)
            else:
                for ep in sorted(discovered, key=lambda e: order_d.get(e.get("status","discovered"),3)):
                    path   = ep.get("path",""); method = ep.get("method","GET")
                    hits   = ep.get("hit_count",0); thr_h = ep.get("threat_hits",0)
                    status = ep.get("status","discovered"); src = ep.get("source","")
                    desc   = ep.get("description",""); last_ip = ep.get("last_ip","")
                    last_t = ep.get("last_hit","")
                    threat_line = (f"<div style='font-family:var(--mono);font-size:.6rem;"
                                   f"color:var(--red);margin-top:3px'>⚠ {thr_h} threat hits</div>"
                                   if thr_h else "")
                    last_line = (f"<div class='ep-meta'>last: {last_ip} @ {last_t}</div>"
                                 if hits else "")
                    st.markdown(f"""
                    <div class='ep-discovered {status}'>
                      <div class='ep-status-dot {status}'></div>
                      {_method_badge(method)}<span class='ep-path'>{path}</span>
                      <div class='ep-meta'>{hits} hits
                        <span class='ep-source'>{SOURCE_LABELS.get(src,src)}</span>
                      </div>
                      {"<div style='font-family:var(--body);font-size:.67rem;color:var(--dim);font-style:italic;margin-top:3px'>" + desc + "</div>" if desc else ""}
                      {threat_line}{last_line}
                    </div>""", unsafe_allow_html=True)

        with ec2:
            st.markdown("<div class='section-hdr bait'>⬡ Argus Bait Traps</div>",
                        unsafe_allow_html=True)
            for ep in sorted(bait_eps, key=lambda e: order_b.get(e.get("status","clean"),2)):
                path   = ep.get("path",""); method = ep.get("method","GET")
                hits   = ep.get("hit_count",0); thr_h = ep.get("threat_hits",0)
                status = ep.get("status","clean"); last_ip = ep.get("last_ip","")
                last_t = ep.get("last_hit","")
                threat_line = (f"<div style='font-family:var(--mono);font-size:.6rem;"
                               f"color:var(--red);margin-top:3px'>⚠ {thr_h} threat hits</div>"
                               if thr_h else "")
                last_line = (f"<div class='ep-meta'>last: {last_ip} @ {last_t}</div>"
                             if hits else "")
                st.markdown(f"""
                <div class='ep-bait {status}'>
                  <div class='ep-status-dot {status}'></div>
                  {_method_badge(method)}<span class='ep-path'>{path}</span>
                  <div class='ep-meta'>{hits} hits</div>
                  {threat_line}{last_line}
                </div>""", unsafe_allow_html=True)

        with st.expander("🔎 Raw Request Log", expanded=False):
            if logs:
                df = pd.DataFrame(logs[:50])[["timestamp","ip","method","path",
                    "threat_score","threats_detected","response_served","mode"]]
                df.columns = ["Time","IP","Method","Path","Score","Threats","Response","Mode"]
                st.dataframe(df, use_container_width=True, hide_index=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # Footer
    st.markdown(
        f"<div style='font-family:var(--mono);font-size:.58rem;color:var(--dim);"
        f"padding:5px 14px;border-top:1px solid var(--border)'>"
        f"<span class='dot g'></span>ARGUS v3 · AGENTS: SENTINEL ARCHON MIRAGE ORACLE"
        f" · LIVE · {POLL_SECS}s · {time.strftime('%H:%M:%S')}</div>",
        unsafe_allow_html=True)


# ════════════════════════════════════════════════════════════════════════════════
# ENTRY
# ════════════════════════════════════════════════════════════════════════════════
if not st.session_state.api_confirmed:
    render_connect()
else:
    render_shell()
    live_ops()
