#!/usr/bin/env python3
import json
import os
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    if _s is not None and hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

CODE_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent.resolve()
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import ai_sec_scan

# Same data folder as dashboard_server.py (AISEC_HOME for pip installs), so both read the same projects.json/.env.
BASE = ai_sec_scan.user_data_dir(CODE_DIR)

PROJECTS_FILE = BASE / "projects.json"


def load_telegram_env() -> dict[str, str]:
    vals = {}
    env_path = BASE / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k.startswith("TELEGRAM_"):
                vals[k] = v.strip().strip('"').strip("'")
    return vals


_TG_ENV = load_telegram_env()
TELEGRAM_TOKEN = (_TG_ENV.get("TELEGRAM_TOKEN") or os.getenv("TELEGRAM_TOKEN", "")).strip()
TELEGRAM_CHAT_ID = (_TG_ENV.get("TELEGRAM_CHAT_ID") or os.getenv("TELEGRAM_CHAT_ID", "")).strip()


def load_projects():
    packaged = ai_sec_scan.is_msix_packaged()
    default = [] if packaged else [{"name": BASE.name, "path": "."}]
    if not PROJECTS_FILE.exists():
        return list(default)
    try:
        data = json.loads(PROJECTS_FILE.read_text(encoding="utf-8-sig"))
        if isinstance(data, list):
            valid = [p for p in data if isinstance(p, dict) and p.get("path")]
            if valid:
                return valid
            return [] if packaged else list(default)
    except Exception as e:
        print(f"[warn] Could not read projects.json: {e}")
    return list(default)


TELEGRAM_MAX_CHARS = 4000  # Telegram rejects messages over 4096 characters; keep a margin


def fit_telegram_message(message: str, limit: int = TELEGRAM_MAX_CHARS) -> str:
    """Cut a long alert at a line boundary and say how many lines were left out (full text is in the console)."""
    if len(message) <= limit:
        return message
    lines = message.split("\n")
    kept, size = [], 0
    reserve = 80  # room for the truncation note
    for line in lines:
        if size + len(line) + 1 > limit - reserve:
            break
        kept.append(line)
        size += len(line) + 1
    if not kept:  # a single huge line
        return message[: limit - reserve] + "\n... (truncated; see the console log for the full report)"
    return "\n".join(kept) + f"\n... (truncated: {len(lines) - len(kept)} more line(s); see the console log for the full report)"


def send_telegram(message):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("[info] Skipping Telegram alert (TELEGRAM_TOKEN / TELEGRAM_CHAT_ID not set in .env)")
        return
    message = fit_telegram_message(message)

    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    data = {"chat_id": TELEGRAM_CHAT_ID, "text": message}
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        ok = json.loads(body).get("ok", False)
        print("[ok] Telegram alert sent" if ok else "[error] Telegram API failed")
    except Exception as e:
        print(f"[error] Telegram send failed: {e}")


def scan_project(proj):
    name = str(proj.get("name", "Unnamed"))
    raw_path = Path(str(proj.get("path", ".")))
    target = (BASE / raw_path).resolve() if not raw_path.is_absolute() else raw_path.resolve()

    if not target.exists():
        print(f"  [skip] '{name}' — directory not found: {target}")
        return name, []

    print(f"  [scan] Scanning '{name}' ({target})...")
    try:
        findings = ai_sec_scan.scan_target(str(target))
    except Exception as e:
        print(f"  [error] Scan failed for '{name}': {type(e).__name__}: {e}")
        return name, [
            {
                "severity": "HIGH",
                "rule": "scan-failed",
                "location": str(target),
                "detail": f"Scan failed: {type(e).__name__}",
                "advice": "Open the Dashboard and retry scanning this project manually.",
            }
        ]
    return name, findings


def main():
    projects = load_projects()
    if not projects:
        print("[info] No projects configured in projects.json; add a project in the Dashboard first.")
        return
    print(f"[{datetime.now():%H:%M:%S}] Starting scheduled scan ({len(projects)} project(s))...")

    alert_lines = []
    total_crit = 0
    total_high = 0

    for proj in projects:
        name, findings = scan_project(proj)
        crit_items = [f for f in findings if f.get("severity") == "CRITICAL"]
        high_items = [f for f in findings if f.get("severity") == "HIGH"]
        crit = len(crit_items)
        high = len(high_items)
        total_crit += crit
        total_high += high
        print(f"    -> {name}: {len(findings)} findings (CRITICAL={crit}, HIGH={high})")

        if crit > 0 or high > 0:
            alert_lines.append(f"📁 {name}: CRITICAL={crit}, HIGH={high}")
            for item in (crit_items + high_items)[:3]:
                alert_lines.append(f"   • [{item.get('severity')}] {item.get('rule')} @ {item.get('location')}")

    if total_crit > 0 or total_high > 0:
        header = (
            f"🚨 MurusGate Daily Alert ({datetime.now():%Y-%m-%d %H:%M})\n"
            f"Total risks found: CRITICAL={total_crit}, HIGH={total_high}\n"
        )
        msg = header + "\n".join(alert_lines)
        print("\n" + msg)
        send_telegram(msg)
    else:
        print(f"[ok] All {len(projects)} project(s) clean — no alert sent.")


if __name__ == "__main__":
    main()
