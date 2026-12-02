<p align="center"><img src="docs/murusgate-banner.png" alt="MurusGate — Pre-Launch Security Gate" width="760"></p>

# MurusGate (v1.2.3 — Pre-Launch Security Gate for Code & AI Projects)

**Free Pre-Launch Security Check for Every Developer — Runs Strictly Inside Your Project Folder Before You Deploy Your Website or App**

MurusGate is a fast, local-first security auditing suite built around one strict engineering philosophy: **"Catch real threats, never harass developers with false alarms."** It runs with **zero third-party Python runtime dependencies**, never auto-modifies your source code, and produces crisp, prioritized HTML Remediation Reports & SARIF 2.1.0 output with CWE/OWASP tags and Before/After fix playbooks.

## Core Capabilities

- **Low-False-Positive Secret & Leak Detection:** Detects AWS/STS keys, OpenAI/Anthropic/OpenRouter/Perplexity/Replicate/Groq/xAI keys, Stripe & Omise live keys, GitHub/GitLab/Slack/Telegram/Resend/Supabase PAT/PlanetScale/PostHog (`phx_` only, ignoring `phc_`)/Vault/Databricks/age keys, **Base64-decoded Supabase `service_role` JWTs** (ignoring public `anon` JWTs), GCP Service Account JSONs, Azure Blob SAS URLs, private keys, DB URIs, sensitive infra/signing files (`terraform.tfstate`, `*.keystore`, `AuthKey_*.p8`), and recent Git commit history leaks — while automatically downgrading gitignored local files and public Firebase client configs to `INFO`.
- **Cloud, Container, Mobile & Full-Stack Sniper:** Catches open AWS S3 ACLs (`public-read`), Firebase Firestore/Storage & Realtime Database (`if true` / `.read: true`), Supabase `DISABLE ROW LEVEL SECURITY` and permissive write RLS policies (`USING (true)`), Azure Blob anonymous access, Docker `privileged: true` / socket mounts / `COPY . .` without `.dockerignore`, Kubernetes insecure `securityContext` & `cluster-admin`, Terraform wildcard IAM & open SGs, Cloudflare `wrangler.toml` plaintext secrets, Electron `webPreferences`, Tauri CSP, Android/iOS manifest & SSL bypasses, Express root static exposure, and Django/Flask/Next.js production footguns.
- **Software Supply Chain & CI/CD Defense:** Inspects `package.json` lifecycle scripts (`preinstall`/`postinstall`, non-suppressible), malicious Python `setup.py` install hooks (AST Kill-Chain, non-suppressible), Trojan Source BiDi Unicode (`CVE-2021-42574`), GitHub Actions `permissions: write-all`, `pull_request_target`, `run:` script injection, and unpinned third-party actions, `curl | sh` pipelines, plus live CVE audits via OSV.dev (`requirements.txt`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `go.sum`, `pubspec.lock`) and Root-CVE-grouped `npm audit`.
- **High-Precision Code, Crypto & Kill-Chain Auditing:** Python AST intra-procedural taint tracking (multi-line SQLi, SSTI, OS command injection), AST obfuscated backdoors, `.env` network exfiltration, unsafe deserialization (`pickle`/`marshal`/`torch.load` without `weights_only=True`), JS/TS Prototype Pollution (brace-balanced Kill-Chain), constant-time HMAC signature timing attacks, structural ReDoS regex analysis, weak ciphers/hashes/PRNGs, hardcoded JWT secrets, insecure auth cookies, NoSQL/Mass Assignment, unverified payment webhooks, XML XXE parsers, and AWS IMDSv1 metadata calls.
- **Runtime AI & LLM Guardrails (`guardrails.py` & OWASP LLM05):** Detects LLM SDK output flowing into `exec`/`eval`/SQL/unsanitized HTML, blocks English, Thai & Base64-encoded prompt injections, redacts leaked PII/API keys/Supabase `service_role` JWTs, stops **AI Markdown Image Data Exfiltration**, and includes `check_tool_call()` (SSRF/path-traversal/shell guard) and `wrap_untrusted_context()` for RAG/Agent apps.
- **Developer Workflow Ergonomics:** Supports `--baseline` / `--write-baseline` (adopt on legacy repos and gate only NEW findings), `--diff origin/main` (PR-delta scanning), `--format json|text|compact` (clean pipeable JSON on stdout), `--offline` (air-gapped / deterministic sub-second runs), `--list-rules`, and `--explain RULE_ID` with CWE/OWASP tags and Before/After playbooks.
- **Read-Only Remediation Reports (`--report` & `/api/report`):** Generates a self-contained HTML Remediation Report with prioritized findings, CWE/OWASP badges, step-by-step fix checklists, and exact Before/After code snippets — without ever touching your project files.
- **Deterministic Pre-Commit Gate (`--install-hook`):** Blocks `CRITICAL`/`HIGH` leaks in `<1 second` right before `git commit`.

## Quick Start (CLI & pip)

```bash
# Optional: install CLI entry points locally (zero external dependencies)
pip install .

# 1. Run a full security scan & generate a Read-Only HTML Remediation Report
python ai_sec_scan.py /path/to/your-project --report remediation-report.html

# 2. Enforce a CI/CD quality gate (exits 1 if HIGH or CRITICAL findings exist)
python ai_sec_scan.py /path/to/your-project --fail-on HIGH

# 3. Adopt on a legacy repository (baseline existing issues, block only NEW findings)
python ai_sec_scan.py /path/to/your-project --write-baseline .murusgate-baseline.json
python ai_sec_scan.py /path/to/your-project --baseline .murusgate-baseline.json --fail-on HIGH

# 4. PR-delta scan & pipeable pure JSON / offline air-gapped mode
python ai_sec_scan.py /path/to/your-project --diff origin/main --format compact --fail-on HIGH
python ai_sec_scan.py /path/to/your-project --offline --format json

# 5. Inspect built-in rules & print Before/After fix playbook in your terminal
python ai_sec_scan.py --list-rules
python ai_sec_scan.py --explain js-prototype-pollution-unsafe-merge

# 6. Install the Git Pre-Commit Sniper Gate (blocks leaks before commit)
python ai_sec_scan.py /path/to/your-project --install-hook

# 7. Launch the Local Security Dashboard (opens a one-time authenticated URL on a random local port;
#    set AISEC_PORT=8765 to pin the port)
python dashboard_server.py

# 8. Export SARIF 2.1.0 for GitHub Code Scanning (CWE/OWASP tags, helpUri, security-severity, stable fingerprints)
python ai_sec_scan.py /path/to/your-project --sarif murusgate.sarif

# 9. Run the Adversarial Sniper Self-Test Suite
python aisec_selftest_sniper.py
```

**Exit codes:** `0` = passed, `1` = findings at or above `--fail-on`, `2` = usage or scan error (fail closed: missing target, refused scope, invalid `--baseline`/`--diff`, or `--staged` outside a Git repository).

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
      - uses: poejirawat-sys/MurusGate@v1.2.3
        with:
          target: "."
          fail-on: "HIGH"
          report-path: "murusgate-report.html"
```

To scan only the files a pull request changes, pass `diff-base` and check out the full history so the base ref exists (otherwise the step fails closed with exit code `2`):

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: poejirawat-sys/MurusGate@v1.2.3
        with:
          diff-base: "origin/${{ github.base_ref }}"
          fail-on: "HIGH"
```

`diff-base` scans files changed since the base ref plus new untracked files, and works when `target` is a subfolder of the repository.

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
