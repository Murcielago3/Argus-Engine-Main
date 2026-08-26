from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid


def ts() -> str:
    return datetime.utcnow().strftime("%H:%M:%S")

def ts_full() -> str:
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")

def uid() -> str:
    return str(uuid.uuid4())[:8]


class LoginRequest(BaseModel):
    username: Optional[str] = "admin"
    password: str


class RequestLog(BaseModel):
    id:               str   = Field(default_factory=uid)
    timestamp:        str   = Field(default_factory=ts)
    ip:               str   = "unknown"
    method:           str   = "GET"
    path:             str   = "/"
    body:             Optional[str] = None
    threat_score:     float = 0.0
    threats_detected: List[str] = []
    mode:             str   = "normal"
    response_served:  str   = "real"


class AttackerIntel(BaseModel):
    """Everything we can infer/extract about an attacker while they're in the tarpit."""
    ip:               str
    first_seen:       str   = Field(default_factory=ts_full)
    last_seen:        str   = Field(default_factory=ts_full)
    user_agents:      List[str] = []
    paths_probed:     List[str] = []
    payloads:         List[str] = []
    threat_types:     List[str] = []
    total_requests:   int   = 0
    # Inferred / geo
    hostname:         Optional[str] = None
    org:              Optional[str] = None
    country:          Optional[str] = None
    asn:              Optional[str] = None
    tool_fingerprint: Optional[str] = None   # e.g. "sqlmap", "custom-python"
    llm_profile:      Optional[str] = None   # AI-generated attacker profile
    risk_label:       str   = "unknown"      # script_kiddie | targeted | apt | bot


class TarpitSession(BaseModel):
    id:                  str   = Field(default_factory=uid)
    ip:                  str
    start_time:          str   = Field(default_factory=ts)
    requests_count:      int   = 0
    fake_data_served_mb: float = 0.0
    time_wasted_seconds: float = 0.0
    active:              bool  = True
    attacker_name:       str   = "Unknown"
    blocked:             bool  = False
    flagged:             bool  = False


class SecurityEvent(BaseModel):
    id:          str  = Field(default_factory=uid)
    timestamp:   str  = Field(default_factory=ts)
    severity:    str  = "low"   # low | medium | high | critical
    event_type:  str  = ""
    description: str  = ""
    ip:          str  = ""
    flagged:     bool = False
    acknowledged:bool = False


class AgentMessage(BaseModel):
    id:        str           = Field(default_factory=uid)
    timestamp: str           = Field(default_factory=ts)
    agent:     str           = ""   # detection | strategy | deception | analyst
    role:      str           = ""
    message:   str           = ""
    decision:  Optional[str] = None


class EndpointStatus(BaseModel):
    path:           str
    method:         str   = "GET"
    hit_count:      int   = 0
    last_hit:       Optional[str] = None
    last_ip:        Optional[str] = None
    threat_hits:    int   = 0
    status:         str   = "clean"   # clean | probed | under_attack


class SystemState(BaseModel):
    threat_score:       float = 0.0
    mode:               str   = "normal"
    total_requests:     int   = 0
    tarpit_sessions:    int   = 0
    total_time_wasted:  float = 0.0
    total_fake_data_mb: float = 0.0
    attack_narrative:   str   = ""
    blocked_ips:        List[str] = []
    flagged_event_ids:  List[str] = []


class DiscoveredEndpoint(BaseModel):
    """An endpoint found on the TARGET WEBSITE by the scanner."""
    id:           str  = Field(default_factory=uid)
    path:         str
    method:       str  = "GET"
    source:       str  = "probe"     # openapi | html_crawl | html_form | js_mine | robots_txt | probe
    description:  str  = ""
    tags:         List[str] = []
    http_status:  Optional[int] = None
    discovered_at:str  = Field(default_factory=ts)
    # Live monitoring data (updated as real traffic hits this path)
    hit_count:    int  = 0
    threat_hits:  int  = 0
    last_hit:     Optional[str] = None
    last_ip:      Optional[str] = None
    status:       str  = "discovered"  # discovered | active | probed | under_attack


class ScanState(BaseModel):
    """Tracks the progress/result of a target scan."""
    target_url:   str  = ""
    status:       str  = "idle"      # idle | scanning | done | error
    phase:        str  = ""          # openapi | html | js | robots | probe | done
    endpoints_found: int = 0
    started_at:   Optional[str] = None
    finished_at:  Optional[str] = None
    error:        Optional[str] = None
