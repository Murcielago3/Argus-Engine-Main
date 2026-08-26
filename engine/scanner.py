"""
engine/scanner.py
Target Website API Discovery Engine

Discovers real endpoints on a target site using multiple methods:
  1. OpenAPI / Swagger spec  (/openapi.json, /swagger.json, /api-docs, etc.)
  2. HTML crawl              (href/src/action/fetch/axios patterns)
  3. JS file mining          (fetch(), axios(), XMLHttpRequest patterns)
  4. robots.txt + sitemap.xml
  5. Common API path probe   (HEAD requests against a wordlist)

Returns a list of DiscoveredEndpoint objects.
"""
import re
import json
import threading
import time
from html.parser import HTMLParser
from typing import List, Set, Dict, Optional
from urllib.parse import urljoin, urlparse

import requests

from utils.models import DiscoveredEndpoint, ts


# ── HTTP helper ────────────────────────────────────────────────────────────────
_SESSION = requests.Session()
_SESSION.headers.update({"User-Agent": "Argus-Scanner/2.0 (security-monitor)"})
_TIMEOUT = 6


def _get(url: str) -> Optional[requests.Response]:
    try:
        r = _SESSION.get(url, timeout=_TIMEOUT, allow_redirects=True)
        return r
    except Exception:
        return None


def _head(url: str) -> Optional[int]:
    try:
        r = _SESSION.head(url, timeout=4, allow_redirects=True)
        return r.status_code
    except Exception:
        return None


# ── OpenAPI / Swagger discovery ────────────────────────────────────────────────
OPENAPI_PATHS = [
    "/openapi.json", "/openapi.yaml",
    "/swagger.json", "/swagger.yaml",
    "/api-docs", "/api-docs.json",
    "/api/swagger.json", "/api/openapi.json",
    "/v1/openapi.json", "/v2/api-docs",
    "/docs/openapi.json", "/.well-known/openapi",
    "/api/v1/openapi.json", "/api/v2/openapi.json",
]


def _parse_openapi(spec: dict, base: str) -> List[DiscoveredEndpoint]:
    results = []
    paths = spec.get("paths", {})
    for path, methods in paths.items():
        for method in methods:
            if method.lower() in ("get","post","put","patch","delete","head","options"):
                info = methods[method]
                results.append(DiscoveredEndpoint(
                    path=path,
                    method=method.upper(),
                    source="openapi",
                    description=info.get("summary") or info.get("description") or "",
                    tags=info.get("tags", []),
                ))
    return results


def _scan_openapi(base: str) -> List[DiscoveredEndpoint]:
    for path in OPENAPI_PATHS:
        r = _get(urljoin(base, path))
        if r and r.status_code == 200:
            try:
                spec = r.json()
                if "paths" in spec:
                    eps = _parse_openapi(spec, base)
                    if eps:
                        return eps
            except Exception:
                pass
    return []


# ── HTML link extractor ────────────────────────────────────────────────────────
class _LinkParser(HTMLParser):
    def __init__(self, base: str):
        super().__init__()
        self.base   = base
        self.links:  Set[str] = set()
        self.scripts:Set[str] = set()
        self.forms:  List[Dict] = []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag == "a"      and "href" in d: self._add(d["href"])
        if tag == "form":
            action = d.get("action","")
            method = d.get("method","get").upper()
            if action:
                self.forms.append({"path": action, "method": method})
        if tag == "script" and "src" in d: self.scripts.add(d["src"])
        if tag == "link"   and "href" in d: self._add(d["href"])

    def _add(self, href: str):
        if not href or href.startswith("#") or href.startswith("mailto:"): return
        full = urljoin(self.base, href)
        parsed = urlparse(full)
        if urlparse(self.base).netloc == parsed.netloc:
            self.links.add(parsed.path or "/")


def _paths_from_html(base: str, html: str) -> tuple:
    p = _LinkParser(base)
    try:
        p.feed(html)
    except Exception:
        pass
    return p.links, p.scripts, p.forms


# ── JS file mining ─────────────────────────────────────────────────────────────
_JS_PATTERNS = [
    # fetch("/api/...")  axios.get("/api/...")  axios.post(...)
    r'''(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*['"`]([^'"`\s\)]{3,}[^'"`\s\)]+)''',
    # "/api/users"  '/api/auth/login'  `${base}/api/data`
    r'''['"`](/(?:api|v\d|rest|graphql|gql)[/\w\-\.]+)['"`]''',
    # route("/users")  app.get("/health")
    r'''\.(?:get|post|put|delete|patch|use|route)\s*\(\s*['"`](/[/\w\-\.\:]+)''',
]
_JS_METHODS = re.compile(
    r'''(axios\.(get|post|put|delete|patch)|fetch\s*\(|"(GET|POST|PUT|DELETE|PATCH)"|'(GET|POST|PUT|DELETE|PATCH)')''',
    re.IGNORECASE
)


def _mine_js(js_content: str) -> List[tuple]:
    """Returns list of (method, path) guesses from JS source."""
    found = []
    for pattern in _JS_PATTERNS:
        for m in re.finditer(pattern, js_content, re.IGNORECASE):
            path = m.group(1)
            if not path or len(path) < 2: continue
            # Try to guess method from context around match
            start = max(0, m.start() - 20)
            ctx   = js_content[start:m.start() + 10].lower()
            method = "GET"
            if "post"   in ctx: method = "POST"
            elif "put"  in ctx: method = "PUT"
            elif "delet" in ctx: method = "DELETE"
            elif "patch" in ctx: method = "PATCH"
            found.append((method, path))
    return found


# ── robots.txt + sitemap ───────────────────────────────────────────────────────
def _scan_robots(base: str) -> List[str]:
    paths = []
    r = _get(urljoin(base, "/robots.txt"))
    if r and r.status_code == 200:
        for line in r.text.splitlines():
            line = line.strip()
            if line.lower().startswith(("disallow:", "allow:")):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    paths.append(path)
    return paths


# ── Common API path probe ──────────────────────────────────────────────────────
COMMON_PATHS = [
    # Health / meta
    "/health", "/healthz", "/ping", "/status", "/ready", "/live",
    "/version", "/info", "/metrics",
    # Auth
    "/api/auth/login", "/api/auth/logout", "/api/auth/register",
    "/api/auth/refresh", "/api/login", "/login", "/logout",
    # REST resources (common naming)
    "/api/users", "/api/user", "/api/profile",
    "/api/products", "/api/items", "/api/orders",
    "/api/admin", "/api/settings", "/api/config",
    "/api/search", "/api/upload", "/api/data",
    # Versioned
    "/api/v1", "/api/v2", "/v1", "/v2",
    "/api/v1/users", "/api/v1/auth", "/api/v1/health",
    # GraphQL
    "/graphql", "/gql", "/api/graphql",
    # Docs
    "/docs", "/redoc", "/swagger",
    # Files
    "/robots.txt", "/sitemap.xml",
]


def _probe_common(base: str, skip: Set[str]) -> List[DiscoveredEndpoint]:
    found = []
    parsed_base = urlparse(base)

    def _probe(path):
        if path in skip:
            return
        code = _head(urljoin(base, path))
        if code and code not in (404, 410):
            found.append(DiscoveredEndpoint(
                path=path,
                method="GET",
                source="probe",
                http_status=code,
                description=f"Responded {code}",
            ))

    threads = [threading.Thread(target=_probe, args=(p,), daemon=True)
               for p in COMMON_PATHS]
    for t in threads: t.start()
    for t in threads: t.join(timeout=8)
    return found


# ── Master scanner ─────────────────────────────────────────────────────────────
def scan_target(base: str, progress_cb=None) -> List[DiscoveredEndpoint]:
    """
    Full discovery scan of `base` URL.
    progress_cb(step: str, count: int) called after each phase.
    Returns deduplicated list of DiscoveredEndpoint.
    """
    base    = base.rstrip("/")
    results: List[DiscoveredEndpoint] = []
    seen:    Set[str] = set()    # "METHOD:/path"

    def _add(eps):
        for ep in eps:
            key = f"{ep.method}:{ep.path}"
            if key not in seen:
                seen.add(key)
                results.append(ep)

    # Phase 1 — OpenAPI
    if progress_cb: progress_cb("openapi", len(results))
    _add(_scan_openapi(base))

    # Phase 2 — HTML crawl of root
    if progress_cb: progress_cb("html", len(results))
    html_links: Set[str] = set()
    html_scripts: Set[str] = set()
    html_forms = []
    r = _get(base + "/")
    if r and r.status_code == 200 and "html" in r.headers.get("content-type","").lower():
        html_links, html_scripts, html_forms = _paths_from_html(base, r.text)
        for path in html_links:
            if path and path not in ("/",):
                _add([DiscoveredEndpoint(path=path, method="GET", source="html_crawl")])
        for form in html_forms:
            _add([DiscoveredEndpoint(
                path=form["path"], method=form["method"], source="html_form"
            )])

    # Phase 3 — JS mining
    if progress_cb: progress_cb("js", len(results))
    js_eps = []
    for js_src in list(html_scripts)[:8]:   # cap at 8 JS files
        full_url = urljoin(base, js_src)
        if urlparse(full_url).netloc != urlparse(base).netloc:
            continue
        jr = _get(full_url)
        if jr and jr.status_code == 200:
            for method, path in _mine_js(jr.text):
                js_eps.append(DiscoveredEndpoint(
                    path=path, method=method, source="js_mine"
                ))
    _add(js_eps)

    # Phase 4 — robots.txt
    if progress_cb: progress_cb("robots", len(results))
    for path in _scan_robots(base):
        _add([DiscoveredEndpoint(path=path, method="GET", source="robots_txt")])

    # Phase 5 — common path probe (threaded HEAD requests)
    if progress_cb: progress_cb("probe", len(results))
    _add(_probe_common(base, seen))

    if progress_cb: progress_cb("done", len(results))
    return results
