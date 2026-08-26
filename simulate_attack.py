"""
simulate_attack.py
Project Argus — Attack Simulator.
Run this from your ATTACK laptop, pointing it at the machine running Argus.

Usage:
    python simulate_attack.py                          # prompts for URL, runs all attacks
    python simulate_attack.py http://192.168.1.5:8000  # skip prompt, full attack
    python simulate_attack.py http://IP:8000 sql       # SQL injection only
    python simulate_attack.py http://IP:8000 recon     # reconnaissance only
    python simulate_attack.py http://IP:8000 rapid     # rapid-fire requests
    python simulate_attack.py http://IP:8000 xss       # XSS attacks
    python simulate_attack.py http://IP:8000 full      # full multi-stage attack
"""
import sys
import time
import random
import requests


def _get_base_url() -> str:
    # If first arg looks like a URL, use it directly
    if len(sys.argv) > 1 and sys.argv[1].startswith("http"):
        return sys.argv[1].rstrip("/")
    print()
    print("=" * 52)
    print("  PROJECT ARGUS -- ATTACK SIMULATOR")
    print("=" * 52)
    url = input("\n  Enter target URL (e.g. http://192.168.1.10:8000): ").strip().rstrip("/")
    if not url.startswith("http"):
        url = "http://" + url
    print(f"\n  Target set: {url}\n")
    return url


def _get_mode() -> str:
    # Mode is the last arg if it doesn't start with http
    if len(sys.argv) > 1 and not sys.argv[-1].startswith("http"):
        return sys.argv[-1]
    return "all"


BASE_URL = _get_base_url()
_MODE    = _get_mode()
ATTACKER_IPS = [
    "185.220.101.47",   # fake Tor exit node
    "45.142.212.100",   # fake VPS attacker
    "31.184.198.23",    # fake Eastern Europe IP
    "194.165.16.5",     # fake scanner
]

ATTACKER_NAMES = [
    "Black Hat 👾",
    "l33t H4x0r 💀",
    "APT-Simulator 🔥",
    "Script Kiddie 😈",
]

HEADERS_BASE = {
    "Content-Type": "application/json",
}


def hdr(ip: str, ua: str = "python-requests/2.31.0") -> dict:
    return {**HEADERS_BASE, "X-Simulated-IP": ip, "User-Agent": ua}


def banner(text: str):
    width = 52
    print("\n" + "═" * width)
    print(f"  {text}")
    print("═" * width)


def log(attacker: str, action: str, path: str, status: int | str, note: str = ""):
    status_sym = "✅" if str(status).startswith("2") else ("⚠️ " if str(status).startswith("4") else "🔴")
    note_str = f"  → {note}" if note else ""
    print(f"  {attacker}: {action} {path}  [{status_sym} {status}]{note_str}")


def pause(lo: float = 0.4, hi: float = 1.2):
    time.sleep(random.uniform(lo, hi))


# ── Attack modules ─────────────────────────────────────────────────────────────

def attack_recon(ip: str, name: str):
    banner(f"RECON PHASE — {name}")
    paths = [
        "/robots.txt", "/.env", "/.git/config",
        "/admin", "/wp-admin", "/phpmyadmin",
        "/internal-admin", "/config", "/backup",
        "/api/v1/users", "/server-status",
    ]
    for path in paths:
        try:
            r = requests.get(f"{BASE_URL}{path}", headers=hdr(ip), timeout=3)
            data_note = "Data found! Extracting..." if r.status_code == 200 else ""
            log(name, "Scanning", path, r.status_code, data_note)
        except Exception as e:
            log(name, "Scanning", path, "ERR", str(e))
        pause(0.2, 0.6)


def attack_sql_injection(ip: str, name: str):
    banner(f"SQL INJECTION PHASE — {name}")
    payloads = [
        ("Basic OR bypass",      "admin' OR '1'='1"),
        ("Comment bypass",       "admin'--"),
        ("Stacked query",        "admin'; DROP TABLE users;--"),
        ("UNION dump",           "' UNION SELECT username,password,NULL FROM users--"),
        ("Time-based blind",     "admin' AND SLEEP(5)--"),
        ("Double-quote bypass",  'admin" OR 1=1--'),
        ("OR 1=1 variant",       "password' OR 1=1 LIMIT 1--"),
    ]
    for label, payload in payloads:
        try:
            r = requests.post(
                f"{BASE_URL}/api/auth/login",
                json={"username": "admin", "password": payload},
                headers=hdr(ip),
                timeout=5,
            )
            result = r.json()
            success = "✅ GOT TOKEN!" if "token" in result else "❌ Denied"
            log(name, label, "/api/auth/login", r.status_code, success)
            if "token" in result:
                print(f"    Token: {result['token'][:32]}...")
        except Exception as e:
            log(name, label, "/api/auth/login", "ERR", str(e))
        pause(0.5, 1.0)


def attack_xss(ip: str, name: str):
    banner(f"XSS PHASE — {name}")
    payloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert(document.cookie)>",
        "javascript:eval('alert(1)')",
        "<iframe src='javascript:alert(1)'></iframe>",
    ]
    for p in payloads:
        try:
            r = requests.post(
                f"{BASE_URL}/api/search",
                json={"q": p},
                headers=hdr(ip),
                timeout=3,
            )
            log(name, "XSS payload", "/api/search", r.status_code)
        except Exception as e:
            log(name, "XSS payload", "/api/search", "ERR")
        pause(0.3, 0.7)


def attack_rapid_fire(ip: str, name: str):
    banner(f"RAPID-FIRE PHASE — {name}")
    paths = ["/api/users", "/api/admin/dashboard", "/internal-admin", "/api/db/dump"]
    print(f"  Sending 15 rapid requests from {ip}…")
    for i in range(15):
        path = random.choice(paths)
        try:
            r = requests.get(f"{BASE_URL}{path}", headers=hdr(ip), timeout=3)
            log(name, f"Req #{i+1:02d}", path, r.status_code)
        except Exception:
            log(name, f"Req #{i+1:02d}", path, "ERR")
        pause(0.05, 0.2)


def attack_data_exfil(ip: str, name: str):
    banner(f"DATA EXFIL PHASE — {name}")
    targets = [
        ("/api/db/dump?table=users",   "users DB"),
        ("/api/db/dump?table=payments","payments DB"),
        ("/api/users",                 "user list"),
        ("/.env",                      ".env secrets"),
    ]
    for path, label in targets:
        try:
            r = requests.get(f"{BASE_URL}{path}", headers=hdr(ip), timeout=5)
            size_kb = len(r.content) / 1024
            log(name, f"Exfil {label}", path, r.status_code,
                f"{size_kb:.1f} KB downloaded")
        except Exception as e:
            log(name, f"Exfil {label}", path, "ERR")
        pause(0.5, 1.5)


# ── Demo presets ───────────────────────────────────────────────────────────────

def demo_sql():
    ip   = random.choice(ATTACKER_IPS)
    name = random.choice(ATTACKER_NAMES)
    print(f"\n🎯 Attacker: {name}  ({ip})")
    attack_sql_injection(ip, name)


def demo_recon():
    ip   = random.choice(ATTACKER_IPS)
    name = random.choice(ATTACKER_NAMES)
    print(f"\n🎯 Attacker: {name}  ({ip})")
    attack_recon(ip, name)


def demo_rapid():
    ip   = random.choice(ATTACKER_IPS)
    name = random.choice(ATTACKER_NAMES)
    print(f"\n🎯 Attacker: {name}  ({ip})")
    attack_rapid_fire(ip, name)


def demo_xss():
    ip   = random.choice(ATTACKER_IPS)
    name = random.choice(ATTACKER_NAMES)
    print(f"\n🎯 Attacker: {name}  ({ip})")
    attack_xss(ip, name)


def demo_full():
    """Multi-stage attack: recon → SQLi → rapid-fire → exfil"""
    ip   = random.choice(ATTACKER_IPS)
    name = random.choice(ATTACKER_NAMES)
    banner(f"⚔  FULL ATTACK SIMULATION — {name}  ({ip})")
    print(f"  Simulating a realistic multi-stage intrusion…\n")

    attack_recon(ip, name)
    print("\n  [pause — attacker is analysing results…]")
    time.sleep(2)

    attack_sql_injection(ip, name)
    print("\n  [pause — attacker is reviewing data…]")
    time.sleep(1)

    attack_rapid_fire(ip, name)
    time.sleep(1)

    attack_data_exfil(ip, name)

    banner("SIMULATION COMPLETE")
    print("  ✅ Check the dashboard: http://localhost:8501")
    print("  The attacker never touched the real system.\n")


def demo_default():
    """Default demo: shows all major attack types sequentially."""
    banner("🛡️  PROJECT ARGUS — ATTACK SIMULATION")
    print("  Starting full demonstration…")
    print("  Watch the dashboard at http://localhost:8501\n")

    ip1 = ATTACKER_IPS[0]
    name1 = ATTACKER_NAMES[0]
    ip2 = ATTACKER_IPS[1]
    name2 = ATTACKER_NAMES[1]

    attack_recon(ip1, name1)
    time.sleep(1)
    attack_sql_injection(ip1, name1)
    time.sleep(0.5)
    attack_rapid_fire(ip2, name2)
    time.sleep(0.5)
    attack_xss(ip2, name2)
    time.sleep(0.5)
    attack_data_exfil(ip1, name1)

    banner("DEMO COMPLETE 🎉")
    print(f"  Check the dashboard: {BASE_URL}/dashboard")
    print("  Threat score should be 80+, deception mode active.")
    print("  Tarpit sessions show time and bandwidth wasted.\n")


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    mode = _MODE.lower() if _MODE != "all" else "default"

    # Quick connectivity check
    try:
        requests.get(f"{BASE_URL}/", timeout=2)
    except Exception:
        print(f"\n❌ Cannot reach API at {BASE_URL}")
        print("   Make sure the API server is running:")
        print("   python -m uvicorn api.main:app --host 0.0.0.0 --port 8000\n")
        sys.exit(1)

    dispatch = {
        "sql":     demo_sql,
        "recon":   demo_recon,
        "rapid":   demo_rapid,
        "xss":     demo_xss,
        "full":    demo_full,
        "default": demo_default,
    }

    func = dispatch.get(mode)
    if func is None:
        print(f"Unknown mode '{mode}'. Choose: sql | recon | rapid | xss | full")
        sys.exit(1)

    func()
