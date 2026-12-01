<p align="center"><img src="docs/murusgate-banner.png" alt="MurusGate — Pre-Launch Security Gate" width="760"></p>

# MurusGate (v1.1.0 — Pre-Launch Security Gate for Code & AI Projects)

**Free Pre-Launch Security Check for Every Developer — Runs Strictly Inside Your Project Folder Before You Deploy Your Website or App**

MurusGate is a fast, local-first security auditing suite built around one strict engineering philosophy: **"Catch real threats, never harass developers with false alarms."** It runs with **zero third-party Python runtime dependencies**, never auto-modifies your source code, and produces crisp, prioritized HTML Remediation Reports with Before/After fix playbooks.

## Core Capabilities

- **Low-False-Positive Secret & Leak Detection:** Detects AWS keys, OpenAI/Anthropic keys, Stripe live keys, GitHub/Slack/Telegram tokens, Azure Blob SAS URLs, private keys, DB URIs, and recent Git commit history leaks — while automatically downgrading gitignored local build files and public Firebase client configs to `INFO`.
- **Cloud & Database IaC Sniper:** Catches open AWS S3 ACLs (`public-read`), Firebase Firestore & Realtime Database (`if true` / `.read: true`), Supabase `DISABLE ROW LEVEL SECURITY`, Azure Blob anonymous access, Docker `privileged: true`, and database `bindIp: 0.0.0.0`.
- **Software Supply Chain & CI/CD Defense:** Inspects `package.json` lifecycle scripts (`preinstall`/`postinstall` calling `curl`/`wget`/`powershell`/`node -e`, non-suppressible), GitHub Actions `permissions: write-all` and `run:` script injection (allowing safe `env:` handling), `curl | sh` pipelines, plus live CVE audits via OSV.dev (Python `requirements.txt`, Flutter/Dart `pubspec.lock`) and Root-CVE-grouped `npm audit`.
- **High-Precision Code & Crypto Auditing:** Detects Python AST obfuscated backdoors (`exec(base64.b64decode(...))`), `.env` network exfiltration, unsafe deserialization (`pickle`/`marshal`), SQL injection string interpolation, weak ciphers (`MODE_ECB`/DES/RC4), weak password hashes (MD5/SHA-1), JWT `none`/unverified signatures, XML XXE parsers, and AWS IMDSv1 metadata calls.
- **Runtime AI & LLM Guardrails (`guardrails.py`):** Blocks English & Thai prompt injection attacks, redacts leaked PII/API keys/Azure SAS URLs, and stops **AI Markdown Image Data Exfiltration** while preserving normal Markdown images.
- **Read-Only Remediation Reports (`--report` & `/api/report`):** Generates a self-contained HTML Remediation Report with prioritized findings, real-world impact, step-by-step fix checklists, and exact Before/After code snippets — without ever touching your project files.
- **Deterministic Pre-Commit Gate (`--install-hook`):** Blocks `CRITICAL`/`HIGH` leaks in `<1 second` right before `git commit`.

## Quick Start (CLI & pip)

```bash
# Optional: install CLI entry points locally (zero external dependencies)
pip install .

# 1. Run a full security scan & generate a Read-Only HTML Remediation Report
python ai_sec_scan.py /path/to/your-project --report remediation-report.html

# 2. Enforce a CI/CD quality gate (exits 1 if HIGH or CRITICAL findings exist)
python ai_sec_scan.py /path/to/your-project --fail-on HIGH

# 3. Install the Git Pre-Commit Sniper Gate (blocks leaks before commit)
python ai_sec_scan.py /path/to/your-project --install-hook

# 4. Launch the Local Security Dashboard (opens a one-time authenticated URL on a random local port;
#    set AISEC_PORT=8765 to pin the port)
python dashboard_server.py

# 5. Export SARIF 2.1.0 for GitHub Code Scanning (helpUri, security-severity, stable fingerprints)
python ai_sec_scan.py /path/to/your-project --sarif murusgate.sarif

# 6. Run the Adversarial Sniper Self-Test Suite
python aisec_selftest_sniper.py
```

**Exit codes:** `0` = passed, `1` = findings at or above `--fail-on`, `2` = usage or scan error (missing target, refused scope, or `--staged` outside a Git repository). The gate fails closed: it never reports a clean pass when it could not scan.

## GitHub Actions Usage (`action.yml`)

```yaml
name: MurusGate Audit
on: [push, pull_request]
jobs:
  security-audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: poejirawat-sys/MurusGate@v1.1.0
        with:
          target: "."
          fail-on: "HIGH"
          report-path: "murusgate-report.html"
```

## GitHub Pages Product Site

A ready-to-publish static landing page is included at `docs/index.html`. Enable **Settings -> Pages -> Deploy from `/docs`** on GitHub to publish your product website immediately.

## Custom Rules

Custom organization rules are loaded from the tool directory (`custom_rules.json`) by default so untrusted repositories cannot inject rules. Set `AISEC_ALLOW_PROJECT_RULES=1` if you explicitly want to load a target project's `custom_rules.json`.

## Safety Guarantees

- **Strictly Project-Folder Scoped:** MurusGate only inspects the single project folder you point it to—it explicitly refuses to scan entire drives (`C:\`, `/`) or user home directories, so it never snoops on the rest of your computer.
- **Strictly Read-Only Scanning:** The scanner never auto-edits your application code and never reads or prints `.env` files (the optional Dashboard Telegram notifier reads `.env` or `.telegram_config.json` only if you opt into Telegram alerts).
- **Hardened Local Dashboard:** Bound strictly to `127.0.0.1` on a random port, opened via a one-time launch link that sets an `HttpOnly; SameSite=Strict` session cookie, plus a per-session API token (`X-AISec-Token`), Host/Origin checks, strict CSP, and project-scoped quarantine validation.

## Support This Project

If MurusGate helped protect your project before launch, you can support ongoing security rule updates:

- **Stripe (Global Card / Apple Pay / Google Pay):** [Buy Me a Coffee ($5)](https://buy.stripe.com/9B67sN80LaTl59b8bz2VG06)
- **GitHub Sponsors (0% Fee):** [Sponsor @poejirawat-sys](https://github.com/sponsors/poejirawat-sys)
- **Thailand PromptPay:** Available via QR inside the Dashboard **Buy Me a Coffee** menu (`docs/promptpay-qr.jpg`).
