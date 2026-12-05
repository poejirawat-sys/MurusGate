#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
import re
import secrets
import shutil
import site
import sys
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from urllib.parse import parse_qs, urlparse


if getattr(sys, "frozen", False):
    RESOURCE_DIR = Path(sys._MEIPASS).resolve()
    BASE = Path(sys.executable).parent.resolve()
else:
    RESOURCE_DIR = Path(__file__).parent.resolve()
    BASE = RESOURCE_DIR

if str(RESOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(RESOURCE_DIR))

import ai_sec_scan
import guardrails

# pip installs keep user data (projects.json, .env, reports) in AISEC_HOME, shared with daily_scan.py.
BASE = ai_sec_scan.user_data_dir(BASE)

MAX_JSON_BODY = 65536
MAX_DISCARD_BODY = 8 * 1024 * 1024  # most bytes read and dropped before answering 413


class RequestBodyTooLarge(ValueError):
    """Raised when a JSON request body exceeds MAX_JSON_BODY (answered with HTTP 413)."""


def _find_html() -> Path:
    candidates = [RESOURCE_DIR / "dashboard.html", Path(sys.prefix) / "share" / "murusgate" / "dashboard.html"]
    if site.USER_BASE:  # pip install --user puts data-files under the user base, not sys.prefix
        candidates.append(Path(site.USER_BASE) / "share" / "murusgate" / "dashboard.html")
    for c in candidates:
        if c.exists():
            return c
    return RESOURCE_DIR / "dashboard.html"


HTML_FILE = _find_html()
REPORT_FILE = BASE / "last_report.json"
PROJECTS_FILE = BASE / "projects.json"
TELEGRAM_CFG_FILE = BASE / ".telegram_config.json"
HISTORY_FILE = BASE / "scan_history.json"
QUARANTINE_DIR = BASE / ".quarantine"
QUARANTINE_MANIFEST = QUARANTINE_DIR / "manifest.json"

PROTECTED_FILENAMES = {
    "dashboard_server.py",
    "ai_sec_scan.py",
    "guardrails.py",
    "dashboard.html",
    "daily_scan.py",
    "projects.json",
    "scan_history.json",
    "requirements.txt",
    "custom_rules.json",
    "last_report.json",
    "manifest.json",
    ".env",
    ".gitignore",
    ".aisecignore",
    ".aisecurityignore",
}

NON_QUARANTINE_RULE_PREFIXES = (
    "scan-error",
    "npm-vuln-",
    "pip-vuln-",
    "pub-vuln-",
    "uv-vuln-",
    "poetry-vuln-",
    "cargo-vuln-",
    "go-vuln-",
    "pip-unpinned",
    "env-",
    "git-history-secret",
    "project-path-missing",
    "dependency-scan-skipped",
    "suppressed-findings",
    "custom-rule-rejected",
)

HOST = "127.0.0.1"
PORT = 8765
API_TOKEN = secrets.token_urlsafe(32)
LAUNCH_NONCE = secrets.token_urlsafe(32)
SESSION_COOKIE = secrets.token_urlsafe(32)
_launch_nonce_lock = threading.Lock()
_launch_nonce_used = False
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://{h}" for h in ALLOWED_HOSTS}


class ScanBusy(Exception):
    pass


scan_lock = threading.Lock()
projects_lock = threading.Lock()
quarantine_lock = threading.Lock()
history_lock = threading.Lock()

latest_scan_result = {
    "project": {} if ai_sec_scan.is_msix_packaged() else {"name": f"{BASE.name} (Main Project)", "path": str(BASE), "index": 0},
    "findings": [],
    "guardrails": {},
    "timestamp": None,
}


def _load_telegram_env() -> dict[str, str]:
    vals = {}
    env_path = BASE / ".env"
    if not env_path.exists():
        return vals
    for line in env_path.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("TELEGRAM_"):
            vals[k] = v.strip().strip('"').strip("'")
    return vals


def _calc_score(findings: list[dict]) -> int:
    """Same score as the CLI HTML report and dashboard.html (single implementation in ai_sec_scan)."""
    return ai_sec_scan.security_score(findings)


def _read_json_file(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        backup = path.with_name(f"{path.name}.corrupt-{int(time.time())}")
        try:
            shutil.copy2(path, backup)
        except Exception:
            pass
        print(f"[warn] Could not read {path.name}; backed up to {backup.name}")
        return default


def _write_json_atomic(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_history():
    with history_lock:
        data = _read_json_file(HISTORY_FILE, [])
        return data if isinstance(data, list) else []


def append_history(proj: dict, findings: list[dict], timestamp: str):
    crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in findings if f.get("severity") == "HIGH")
    med = sum(1 for f in findings if f.get("severity") == "MEDIUM")
    entry = {
        "timestamp": timestamp,
        "project_name": proj.get("name", "Project"),
        "project_path": proj.get("path", "."),
        "score": _calc_score(findings),
        "total": len(findings),
        "critical": crit,
        "high": high,
        "medium": med,
    }
    with history_lock:
        hist = _read_json_file(HISTORY_FILE, [])
        if not isinstance(hist, list):
            hist = []
        hist.append(entry)
        hist = hist[-50:]
        _write_json_atomic(HISTORY_FILE, hist)
        return hist


def _default_project_root() -> Path:
    if getattr(sys, "frozen", False) and BASE.name.lower() == "dist":
        parent = BASE.parent.resolve()
        if (parent / "ai_sec_scan.py").is_file() and (parent / "guardrails.py").is_file():
            return parent
    return BASE.resolve()


def load_projects():
    packaged = ai_sec_scan.is_msix_packaged()
    def_root = _default_project_root()
    default = [] if packaged else [{"name": f"{def_root.name} (Main Project)", "path": "."}]
    with projects_lock:
        if not PROJECTS_FILE.exists():
            if not packaged:
                _write_json_atomic(PROJECTS_FILE, default)
            return list(default)
        data = _read_json_file(PROJECTS_FILE, default)
        if isinstance(data, list):
            valid = [
                {"name": str(p.get("name", "Unnamed")), "path": str(p.get("path", "."))}
                for p in data
                if isinstance(p, dict) and p.get("path")
            ]
            if valid:
                return valid
            return [] if packaged else list(default)
        return list(default)


def save_projects(projects):
    with projects_lock:
        _write_json_atomic(PROJECTS_FILE, projects)


def resolve_project(project_index=0):
    projects = load_projects()
    if not projects:
        raise ValueError("No projects configured. Click '+ Add Project' to select a folder to scan.")
    try:
        idx = int(project_index)
    except (TypeError, ValueError):
        idx = 0
    if idx < 0 or idx >= len(projects):
        idx = 0
    proj = projects[idx]
    raw_path = Path(proj["path"])
    base_dir = _default_project_root() if str(proj["path"]).strip() == "." else BASE
    target_path = (base_dir / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()
    return idx, {"name": proj["name"], "path": str(target_path), "raw_path": proj["path"], "index": idx}


def _load_quarantine_manifest():
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    data = _read_json_file(QUARANTINE_MANIFEST, [])
    return data if isinstance(data, list) else []


def _save_quarantine_manifest(items):
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    _write_json_atomic(QUARANTINE_MANIFEST, items)


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def quarantine_file(location: str, rule: str, severity: str, project_index=0):
    with quarantine_lock:
        _, proj = resolve_project(project_index)

        if str(rule or "").startswith(NON_QUARANTINE_RULE_PREFIXES):
            raise ValueError("This finding type should not be quarantined; follow the remediation guidance instead.")
        latest = latest_scan_result
        if latest.get("project", {}).get("path") != proj["path"]:
            raise ValueError("Latest scan belongs to a different project; please re-scan before quarantining.")
        if not any(f.get("location") == location and f.get("rule") == rule for f in latest.get("findings", [])):
            raise ValueError("Finding not present in latest scan results; please re-scan.")

        proj_root = Path(proj["path"]).resolve()

        loc_clean = str(location or "").strip()
        if ":" in loc_clean:
            head, tail = loc_clean.rsplit(":", 1)
            if tail.isdigit():
                loc_clean = head

        if not loc_clean:
            raise ValueError("No target file path specified for quarantine.")

        raw_p = Path(loc_clean)
        target = (proj_root / raw_p).resolve() if not raw_p.is_absolute() else raw_p.resolve()

        if not _is_within(target, proj_root):
            raise ValueError("Quarantine denied: target path is outside the project directory.")

        if _is_within(target, QUARANTINE_DIR):
            raise ValueError("Cannot quarantine files already inside .quarantine.")

        if target.name in PROTECTED_FILENAMES:
            raise ValueError(f"Quarantine denied for protected system file: {target.name}")

        if not target.exists() or not target.is_file():
            raise ValueError(f"File not found: {target}")

        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        qid = f"q_{int(time.time())}_{secrets.token_hex(4)}"
        locked_name = f"{qid}.locked"
        locked_path = QUARANTINE_DIR / locked_name
        file_hash = _sha256_file(target)

        shutil.move(str(target), str(locked_path))

        entry = {
            "id": qid,
            "original_path": str(target),
            "file_name": target.name,
            "project_name": proj["name"],
            "quarantined_file": locked_name,
            "sha256": file_hash,
            "rule": str(rule or "manual"),
            "severity": str(severity or "HIGH"),
            "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        items = _load_quarantine_manifest()
        items.insert(0, entry)
        _save_quarantine_manifest(items)
        return entry, items


def restore_quarantined_file(qid: str):
    with quarantine_lock:
        items = _load_quarantine_manifest()
        idx = next((i for i, x in enumerate(items) if x.get("id") == qid), -1)
        if idx < 0:
            raise ValueError("Quarantine entry not found.")
        entry = items[idx]
        qname = str(entry.get("quarantined_file", ""))
        if not re.match(r"^q_\d+_[0-9a-f]{8}\.locked$", qname):
            raise ValueError("Invalid quarantine filename format.")
        locked_path = (QUARANTINE_DIR / qname).resolve()
        if not locked_path.is_relative_to(QUARANTINE_DIR.resolve()) or not locked_path.is_file():
            raise ValueError("Quarantined file invalid or missing in .quarantine folder.")
        orig_path = Path(entry["original_path"]).resolve()
        if orig_path.name in PROTECTED_FILENAMES:
            raise ValueError("Refused to restore over protected filename.")
        known_roots = []
        for idx_p in range(len(load_projects())):
            try:
                _, rp_info = resolve_project(idx_p)
                known_roots.append(Path(rp_info["path"]).resolve())
            except Exception:
                pass
        if not any(orig_path.is_relative_to(r) for r in known_roots):
            raise ValueError("Refused to restore outside registered project directories.")
        expected_sha = str(entry.get("sha256", "")).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise ValueError("Quarantine entry missing valid 64-hex SHA-256 checksum.")
        actual_sha = hashlib.sha256(locked_path.read_bytes()).hexdigest().lower()
        if actual_sha != expected_sha:
            raise ValueError("Quarantined file SHA-256 integrity mismatch.")
        if orig_path.exists():
            raise ValueError(f"A file already exists at the restore destination: {orig_path}")
        orig_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(locked_path), str(orig_path))
        items.pop(idx)
        _save_quarantine_manifest(items)
        return entry, items


def delete_quarantined_file(qid: str):
    with quarantine_lock:
        items = _load_quarantine_manifest()
        idx = next((i for i, x in enumerate(items) if x.get("id") == qid), -1)
        if idx < 0:
            raise ValueError("Quarantine entry not found.")
        entry = items[idx]
        qname = str(entry.get("quarantined_file", ""))
        if not re.match(r"^q_\d+_[0-9a-f]{8}\.locked$", qname):
            raise ValueError("Invalid quarantine filename format.")
        locked_path = (QUARANTINE_DIR / qname).resolve()
        if not locked_path.is_relative_to(QUARANTINE_DIR.resolve()):
            raise ValueError("Invalid quarantine entry path.")
        if locked_path.is_file():
            locked_path.unlink()
        items.pop(idx)
        _save_quarantine_manifest(items)
        return entry, items


def _get_telegram_creds() -> tuple[str, str]:
    """Read Telegram bot credentials from .env (TELEGRAM_* only) or env, falling back to .telegram_config.json."""
    env_tg = _load_telegram_env()
    tok = (env_tg.get("TELEGRAM_TOKEN") or os.getenv("TELEGRAM_TOKEN", "")).strip()
    cid = (env_tg.get("TELEGRAM_CHAT_ID") or os.getenv("TELEGRAM_CHAT_ID", "")).strip()
    if (not tok or not cid) and TELEGRAM_CFG_FILE.exists():
        cfg = _read_json_file(TELEGRAM_CFG_FILE, {})
        if isinstance(cfg, dict):
            tok = tok or str(cfg.get("token", "")).strip()
            cid = cid or str(cfg.get("chat_id", "")).strip()
    return tok, cid


def send_telegram_summary(scan_data: dict):
    token, chat_id = _get_telegram_creds()
    if not token or not chat_id:
        raise ValueError("TELEGRAM_TOKEN / TELEGRAM_CHAT_ID not configured in .env.")

    proj = scan_data.get("project", {})
    findings = scan_data.get("findings", [])
    scanned = bool(scan_data.get("timestamp"))
    crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in findings if f.get("severity") == "HIGH")
    med = sum(1 for f in findings if f.get("severity") == "MEDIUM")
    score = _calc_score(findings)

    status_icon = "✅" if crit == 0 and high == 0 else ("🚨" if crit > 0 else "⚠️")
    lines = [
        f"{status_icon} MurusGate Report",
        f"Project: {proj.get('name', 'Project')}",
        f"Security Score: {score}%",
        f"Findings: {len(findings)} (CRITICAL={crit}, HIGH={high}, MEDIUM={med})",
        f"Timestamp: {scan_data.get('timestamp', '-')}",
    ]
    for item in findings[:5]:
        lines.append(f"• [{item.get('severity')}] {item.get('rule')} @ {item.get('location')}")
    if not scanned:  # e.g. the setup test message: never report 100% for a project that was not scanned
        lines = ["MurusGate: Telegram alerts are connected.", "No scan has been run yet."]

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": chat_id, "text": "\n".join(lines)}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not body.get("ok"):
            raise ValueError("Telegram API returned an error.")
    return True


scan_progress_lock = threading.Lock()
scan_progress_state = {
    "running": False,
    "project": "",
    "stage": "Idle",
    "detail": "",
    "files_scanned": 0,
    "started_at": 0.0,
    "elapsed_ms": 0,
    "events": [],
}


def _reset_scan_progress(project_name: str):
    with scan_progress_lock:
        scan_progress_state.update({
            "running": True,
            "project": project_name,
            "stage": "Starting",
            "detail": f"Initializing read-only audit on '{project_name}'",
            "files_scanned": 0,
            "started_at": time.monotonic(),
            "elapsed_ms": 0,
            "events": [{
                "ts": time.strftime("%H:%M:%S"),
                "stage": "Starting",
                "detail": f"Initializing read-only audit on '{project_name}'",
            }],
        })


def _record_scan_progress(stage: str, detail: str = "", files_scanned: int | None = None):
    with scan_progress_lock:
        now_m = time.monotonic()
        started = scan_progress_state.get("started_at") or now_m
        scan_progress_state["stage"] = str(stage)
        scan_progress_state["detail"] = str(detail)
        if files_scanned is not None:
            scan_progress_state["files_scanned"] = int(files_scanned)
        scan_progress_state["elapsed_ms"] = int((now_m - started) * 1000)
        events = scan_progress_state["events"]
        events.append({
            "ts": time.strftime("%H:%M:%S"),
            "stage": str(stage),
            "detail": str(detail),
        })
        if len(events) > 120:
            del events[: len(events) - 120]


def _get_scan_progress_snapshot() -> dict:
    with scan_progress_lock:
        snap = dict(scan_progress_state)
        if snap["running"] and snap.get("started_at"):
            snap["elapsed_ms"] = int((time.monotonic() - snap["started_at"]) * 1000)
        snap.pop("started_at", None)
        snap["events"] = list(scan_progress_state["events"])
        return snap


def run_full_scan(project_index=0):
    global latest_scan_result
    if not scan_lock.acquire(blocking=False):
        raise ScanBusy("A scan is already in progress; please wait.")
    progress_open = False  # True until the live progress box has been given a final Complete/Error state
    failure = ""
    try:
        idx, proj = resolve_project(project_index)
        target_dir = Path(proj["path"])
        _reset_scan_progress(proj["name"])
        progress_open = True
        print(f"[scan] starting on '{proj['name']}' ({target_dir})...")

        if target_dir.exists():
            try:
                findings = ai_sec_scan.scan_target(str(target_dir), on_progress=_record_scan_progress)
                _write_json_atomic(REPORT_FILE, findings)
            except Exception as e:
                print("[scan error]", e)
                failure = f"Scanner error: {type(e).__name__}"
                _record_scan_progress("Error", failure)
                findings = [{
                    "severity": "HIGH",
                    "rule": "scan-error",
                    "location": str(target_dir),
                    "detail": f"Scan failed: {type(e).__name__}: {e}",
                    "advice": "Fix the error above and re-run the scan. Results are incomplete.",
                }]
        else:
            failure = f"Project directory not found: {target_dir}"
            _record_scan_progress("Error", failure)
            findings = [
                {
                    "severity": "HIGH",
                    "rule": "project-path-missing",
                    "location": str(target_dir),
                    "detail": f"Project directory not found: {target_dir}",
                    "advice": "Verify the path in projects.json or remove and re-add the project.",
                }
            ]

        _record_scan_progress("Guardrails", "Running AI Guardrails input & output self-test suite")
        try:
            gr = guardrails.run_self_tests()
        except Exception as e:
            print("[guardrails error]", e)
            gr = {}

        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        hist = append_history(proj, findings, ts)
        latest_scan_result = {
            "project": proj,
            "findings": findings,
            "guardrails": gr,
            "timestamp": ts,
            "history": hist,
        }
        with scan_progress_lock:
            n_files = scan_progress_state.get("files_scanned", 0)
            elapsed_s = (time.monotonic() - (scan_progress_state.get("started_at") or time.monotonic()))
        if failure:
            # The last event decides the box color, so a failed scan must not end on "Complete".
            _record_scan_progress("Error", f"Scan did not complete. {failure}")
        else:
            _record_scan_progress("Complete", f"Scanned {n_files} file(s) in {elapsed_s:.2f}s — {len(findings)} finding(s)")
        progress_open = False
        print(f"[scan] done at {ts} ({len(findings)} findings)")
        return latest_scan_result
    finally:
        if progress_open:
            _record_scan_progress("Error", "Scan stopped unexpectedly. Check the server console and retry.")
        with scan_progress_lock:
            scan_progress_state["running"] = False
            if scan_progress_state.get("started_at"):
                scan_progress_state["elapsed_ms"] = int((time.monotonic() - scan_progress_state["started_at"]) * 1000)
        scan_lock.release()


class DashboardHandler(BaseHTTPRequestHandler):
    timeout = 15

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        return self.headers.get("Host", "") in allowed

    def _cookie_name(self) -> str:
        # Browsers share cookies across ports on the same host, so scope the name to this
        # instance's port; otherwise a second MurusGate window would log out the first one.
        return f"murusgate_session_{self.server.server_address[1]}"

    def _session_cookie_ok(self) -> bool:
        cookie_hdr = self.headers.get("Cookie", "")
        for part in cookie_hdr.split(";"):
            k, _, v = part.strip().partition("=")
            if k == self._cookie_name() and secrets.compare_digest(v, SESSION_COOKIE):
                return True
        return False

    def _api_ok(self, is_post: bool) -> bool:
        if not self._host_ok():
            return False
        port = self.server.server_address[1]
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}:
            return False
        if not secrets.compare_digest(self.headers.get("X-AISec-Token", ""), API_TOKEN):
            return False
        if is_post:
            ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return False
        return True

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._send_security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_JSON_BODY:
            # Read and drop the body (bounded) first: closing a socket with unread data resets it, and the client
            # would see a connection error instead of the 413 response.
            left = min(length, MAX_DISCARD_BODY)
            while left > 0:
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
            # Never treat an oversized body as empty: the guardrails playground would report "Clean" for text it never checked.
            raise RequestBodyTooLarge(f"Request body too large ({length} bytes; limit {MAX_JSON_BODY // 1024} KB).")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}

    def _safe_dispatch(self, handler, status: int):
        """Run a request handler; on an unexpected error return a JSON error instead of dropping the socket."""
        try:
            return handler()
        except (BrokenPipeError, ConnectionResetError):
            return None
        except RequestBodyTooLarge as e:
            return self._json({"error": str(e)}, status=413)
        except Exception as e:
            print(f"[server error] {self.command} {urlparse(self.path).path}: {type(e).__name__}: {e}")
            try:
                return self._json({"error": f"{type(e).__name__}: request could not be processed."}, status=status)
            except Exception:
                return None

    def do_GET(self):
        return self._safe_dispatch(self._do_get, 500)

    def do_POST(self):
        return self._safe_dispatch(self._do_post, 400)

    def _do_get(self):
        parsed = urlparse(self.path)
        p = parsed.path
        qs = parse_qs(parsed.query)

        if p.startswith("/api/") and not self._api_ok(is_post=False):
            return self._json({"error": "forbidden"}, status=403)
        if p == "/" and not self._host_ok():
            return self._json({"error": "forbidden"}, status=403)

        if p == "/api/projects":
            return self._json({
                "projects": load_projects(),
                "active": latest_scan_result.get("project", {}),
                "packaged": ai_sec_scan.is_msix_packaged(),
            })

        if p == "/api/report":
            latest = latest_scan_result
            if not latest.get("timestamp"):
                return self._json({"error": "Run a scan first, then download the report."}, status=409)
            proj_path = latest.get("project", {}).get("path", str(BASE))
            doc = ai_sec_scan.generate_remediation_report_html(latest.get("findings", []), proj_path)
            body = doc.encode("utf-8")
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(proj_path).name).strip("-") or "project"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="ai-security-report-{safe_name}.html"')
            self._send_security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/logo.png":
            if not self._host_ok():
                return self._json({"error": "forbidden"}, status=403)
            logo_candidates = [
                Path(getattr(sys, "_MEIPASS", RESOURCE_DIR)) / "docs" / "logo.png",
                RESOURCE_DIR / "docs" / "logo.png",
                BASE / "docs" / "logo.png",
            ]
            logo_file = next((c for c in logo_candidates if c.exists()), None)
            if not logo_file:
                self.send_error(404, "logo.png not found")
                return
            body = logo_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self._send_security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/promptpay-qr.jpg":
            if not self._host_ok():
                return self._json({"error": "forbidden"}, status=403)
            qr_candidates = [
                Path(getattr(sys, "_MEIPASS", RESOURCE_DIR)) / "docs" / "promptpay-qr.jpg",
                RESOURCE_DIR / "docs" / "promptpay-qr.jpg",
                BASE / "docs" / "promptpay-qr.jpg",
            ]
            qr_file = next((c for c in qr_candidates if c.exists()), None)
            if not qr_file:
                self.send_error(404, "promptpay-qr.jpg not found")
                return
            body = qr_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self._send_security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/api/telegram/status":
            tok, cid = _get_telegram_creds()
            return self._json({"configured": bool(tok and cid)})

        if p == "/favicon.ico":
            if not self._host_ok():
                return self._json({"error": "forbidden"}, status=403)
            ico_candidates = [
                Path(getattr(sys, "_MEIPASS", RESOURCE_DIR)) / "app_icon.ico",
                RESOURCE_DIR / "app_icon.ico",
                BASE / "app_icon.ico",
            ]
            ico_file = next((c for c in ico_candidates if c.exists()), None)
            if not ico_file:
                self.send_error(404, "favicon.ico not found")
                return
            body = ico_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/x-icon")
            self._send_security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/api/quarantine":
            with quarantine_lock:
                return self._json({"items": _load_quarantine_manifest()})

        if p == "/api/history":
            return self._json({"history": load_history()})

        if p == "/api/scan":
            proj_idx = qs.get("project", ["0"])[0]
            try:
                return self._json(run_full_scan(proj_idx))
            except ScanBusy as e:
                return self._json({"error": str(e)}, status=409)
            except ValueError as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/status":
            return self._json(latest_scan_result)

        if p == "/api/scan-progress":
            return self._json(_get_scan_progress_snapshot())

        if p == "/":
            global _launch_nonce_used
            launch_param = qs.get("launch", [""])[0]
            if launch_param:
                with _launch_nonce_lock:
                    valid_launch = (not _launch_nonce_used) and secrets.compare_digest(launch_param, LAUNCH_NONCE)
                    if valid_launch:
                        _launch_nonce_used = True
                if valid_launch:
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.send_header("Set-Cookie", f"{self._cookie_name()}={SESSION_COOKIE}; HttpOnly; SameSite=Strict; Path=/")
                    self._send_security_headers()
                    self.end_headers()
                    return
                return self._json({"error": "invalid or expired launch nonce"}, status=403)
            if not self._session_cookie_ok():
                msg = b"<!doctype html><html><body style='font-family:sans-serif;padding:2rem'><h2>MurusGate Session Required</h2><p>This browser does not have an active session for this MurusGate window.</p><p>Close this tab and start MurusGate again (Start-MurusGate.bat, MurusGate.exe, or <code>murusgate-dashboard</code>). It opens a new, authenticated window automatically.</p></body></html>"
                self.send_response(403)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._send_security_headers()
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            if not HTML_FILE.exists():
                self.send_error(404, "dashboard.html not found")
                return
            extra_head = f'<meta name="aisec-token" content="{API_TOKEN}">\n'
            if ai_sec_scan.is_msix_packaged():
                extra_head += '<style id="msix-store-style">#supportBtn,#supportModal{display:none!important;}</style>\n'
            body = HTML_FILE.read_bytes().replace(
                b"</head>",
                (extra_head + "</head>").encode("utf-8"),
                1,
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._send_security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(404, "Not Found")

    def _do_post(self):
        if not self._api_ok(is_post=True):
            return self._json({"error": "forbidden"}, status=403)

        p = urlparse(self.path).path

        if p == "/api/scan":
            try:
                data = self._read_json_body()
            except Exception as e:
                return self._json({"error": f"Invalid JSON body: {e}"}, status=400)
            try:
                return self._json(run_full_scan(data.get("project", 0)))
            except ScanBusy as e:
                return self._json({"error": str(e)}, status=409)
            except ValueError as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/guardrails/test":
            try:
                data = self._read_json_body()
                mode = str(data.get("mode", "input"))
                text = str(data.get("text", ""))
                if mode == "output":
                    ok, result = guardrails.check_output(text)
                else:
                    ok, result = guardrails.check_input(text)
                return self._json({"ok": ok, "mode": mode, "result": result})
            except RequestBodyTooLarge as e:
                return self._json({"error": str(e)}, status=413)
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/shutdown":
            self._json({"ok": True, "message": "Server shutting down"})
            threading.Timer(0.3, self.server.shutdown).start()
            return

        if p == "/api/telegram/config":
            body = self._read_json_body()
            tok = str(body.get("token", "")).strip()
            cid = str(body.get("chat_id", "")).strip()
            if not tok or not cid:
                return self._json({"error": "Please enter both Bot Token and Chat ID."}, status=400)
            _write_json_atomic(TELEGRAM_CFG_FILE, {"token": tok, "chat_id": cid})
            return self._json({"ok": True, "configured": True})

        if p == "/api/notify/telegram":
            try:
                send_telegram_summary(latest_scan_result)
                return self._json({"ok": True})
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/projects":
            try:
                data = self._read_json_body()
                name = str(data.get("name", "")).strip()
                path_str = str(data.get("path", "")).strip().strip('"').strip("'")
                if not name or not path_str:
                    return self._json({"error": "Please provide both project name and directory path."}, status=400)
                raw_path = Path(path_str)
                resolved = (BASE / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()
                if not resolved.exists() or not resolved.is_dir():
                    return self._json({"error": f"Directory not found: {resolved}"}, status=400)
                if resolved.parent == resolved or resolved == Path.home().resolve():
                    return self._json(
                        {"error": "Scanning an entire drive or user home directory is not allowed; select a specific project folder."},
                        status=400,
                    )
                projects = load_projects()
                projects.append({"name": name, "path": str(resolved)})
                save_projects(projects)
                return self._json({"projects": projects, "added_index": len(projects) - 1}, status=201)
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/projects/remove":
            try:
                data = self._read_json_body()
                idx = int(data.get("index", -1))
                projects = load_projects()
                min_idx = 0 if ai_sec_scan.is_msix_packaged() else 1
                if idx < min_idx or idx >= len(projects):
                    return self._json({"error": "Cannot remove the main project or an invalid index."}, status=400)
                projects.pop(idx)
                save_projects(projects)
                return self._json({"projects": projects})
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/quarantine":
            try:
                data = self._read_json_body()
                entry, items = quarantine_file(
                    location=data.get("location", ""),
                    rule=data.get("rule", ""),
                    severity=data.get("severity", "HIGH"),
                    project_index=data.get("project_index", 0),
                )
                return self._json({"entry": entry, "items": items}, status=201)
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/quarantine/restore":
            try:
                data = self._read_json_body()
                entry, items = restore_quarantined_file(str(data.get("id", "")))
                return self._json({"restored": entry, "items": items})
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        if p == "/api/quarantine/delete":
            try:
                data = self._read_json_body()
                entry, items = delete_quarantined_file(str(data.get("id", "")))
                return self._json({"deleted": entry, "items": items})
            except Exception as e:
                return self._json({"error": str(e)}, status=400)

        self.send_error(404, "Not Found")

    def log_message(self, format, *args):
        pass


def main():
    no_browser = "--no-browser" in sys.argv
    bind_port = int(os.environ.get("AISEC_PORT", "0"))
    try:
        server = ThreadingHTTPServer((HOST, bind_port), DashboardHandler)
    except OSError as e:
        print(f"[MurusGate] Failed to bind local server on {HOST}:{bind_port}: {e}", file=sys.stderr)
        sys.exit(1)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/?launch={LAUNCH_NONCE}"

    try:
        latest_scan_result["guardrails"] = guardrails.run_self_tests()
    except Exception:
        pass
    if not no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    print("=" * 56)
    print(f"  MurusGate v{ai_sec_scan.__version__} — Pre-Launch Security Gate")
    print(f"  URL:        {url}")
    print(f"  Workspace:  {BASE}")
    print(f"  Quarantine: {QUARANTINE_DIR}")
    print("=" * 56)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[server] stopped")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
