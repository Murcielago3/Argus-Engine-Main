import re
from typing import List, Tuple

# ── SQL Injection ──────────────────────────────────────────────────────────────
SQL_PATTERNS = [
    r"(\bOR\b|\bAND\b)\s+['\"]\d+['\"]?\s*=\s*['\"]\d+",   # OR '1'='1'
    r"--\s*$",                                                 # SQL comment
    r";\s*(DROP|DELETE|INSERT|UPDATE|SELECT)\b",               # stacked query
    r"\bUNION\b.+\bSELECT\b",                                 # UNION SELECT
    r"'[^']*'[\s]*=[\s]*'[^']*'",                             # '...'='...'
    r"\bEXEC\s*\(",                                            # EXEC(
    r"\bxp_cmdshell\b",                                        # xp_cmdshell
    r"\bSLEEP\s*\(\d+\)",                                      # time-based blind
    r"\bWAITFOR\s+DELAY\b",
    r"OR\s+1\s*=\s*1",
    r"admin'\s*--",
]

# ── Cross-Site Scripting ───────────────────────────────────────────────────────
XSS_PATTERNS = [
    r"<script[^>]*>",
    r"javascript\s*:",
    r"on\w+\s*=\s*['\"]",       # onclick=, onerror=, etc.
    r"<iframe[^>]*>",
    r"document\.cookie",
    r"alert\s*\(",
    r"eval\s*\(",
]

# ── Path Traversal ─────────────────────────────────────────────────────────────
TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",               # URL-encoded ../
    r"%252e%252e",              # double-encoded
    r"/etc/passwd",
    r"/etc/shadow",
    r"c:\\windows\\system32",
    r"boot\.ini",
]

# ── Suspicious Recon Paths ─────────────────────────────────────────────────────
RECON_PATHS = {
    "/admin", "/administrator", "/wp-admin", "/phpmyadmin",
    "/.env", "/.git", "/config", "/backup", "/db",
    "/internal", "/internal-admin", "/secret", "/private",
    "/api/v1/users", "/api/admin", "/console", "/shell",
    "/robots.txt", "/sitemap.xml", "/server-status",
}

# ── User-Agent fingerprints ────────────────────────────────────────────────────
SUSPICIOUS_UA = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab",
    "dirbuster", "gobuster", "wfuzz", "hydra", "burpsuite",
    "python-requests", "curl/",          # common scanner defaults
]


def _match(text: str, patterns: List[str]) -> List[str]:
    text_lower = text.lower()
    hits = []
    for p in patterns:
        if re.search(p, text_lower, re.IGNORECASE):
            hits.append(p)
    return hits


def detect_threats(
    path: str,
    body: str,
    user_agent: str,
    method: str,
) -> Tuple[List[str], float]:
    """
    Returns (list_of_threat_labels, raw_score_increment).
    Score increments are additive so the caller can combine with history.
    """
    threats: List[str] = []
    score: float = 0.0

    combined = f"{path} {body}"

    sql_hits = _match(combined, SQL_PATTERNS)
    if sql_hits:
        threats.append("SQL_INJECTION")
        score += 35 + 5 * len(sql_hits)

    xss_hits = _match(combined, XSS_PATTERNS)
    if xss_hits:
        threats.append("XSS")
        score += 25 + 5 * len(xss_hits)

    traversal_hits = _match(combined, TRAVERSAL_PATTERNS)
    if traversal_hits:
        threats.append("PATH_TRAVERSAL")
        score += 30

    # Recon path check
    clean_path = path.split("?")[0].rstrip("/") or "/"
    if clean_path in RECON_PATHS:
        threats.append("RECON")
        score += 15

    # Suspicious user-agent
    ua_lower = user_agent.lower()
    if any(s in ua_lower for s in SUSPICIOUS_UA):
        threats.append("SCANNER_UA")
        score += 20

    return threats, min(score, 60)   # cap single-request contribution
