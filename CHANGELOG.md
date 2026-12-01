# Changelog

All notable changes to **MurusGate** are documented in this file.

## v1.1.0 (2026-12-01) — Adversarial Audit Hardening & Accuracy Release

### Security Hardening
- **Gitignore & Self-Scan Accuracy (`H1`):** Fixed `git check-ignore` invocation (`literal=False`) and exit-128 error handling so gitignored `.env`, secret files, and PII datasets are respected accurately without false positives.
- **ReDoS & Resource Protection (`H2`, `H3`, `M3`):** Bounded quantifiers in AI instruction and PHP regexes, added 5KB per-line caps across secondary loops, replaced `guardrails.py`'s quadratic email regex, and upgraded `guardrails.py` to full-text overlapping-window scanning with fail-closed limits (eliminating the 65KB truncation bypass).
- **Symlink & Path Escape Prevention (`H4`):** Skips symlinks and non-regular files (e.g., `/dev/zero`, FIFOs) and enforces `root_path` containment before reading or copying `package.json`/lockfiles.
- **Dashboard Session & Port Security (`M1`, `M2`, `L3`, `L4`, `L6`):** Switched local dashboard startup to a one-time launch nonce exchanged for an `HttpOnly; SameSite=Strict` session cookie, bound to an ephemeral port (`0`) by default to prevent port squatting, scoped `.env` loading strictly to `TELEGRAM_*` keys, enforced 64-hex SHA-256 + registered project root checks on Quarantine restore, and returned HTTP 400 on malformed JSON in `POST /api/scan`.
- **Execution & Packaging Hardening (`L1`, `L2`, `L5`, `L7`):** Quoted pre-commit hook paths via `shlex.quote`, fixed `Start-MurusGate.bat` `py -3` fallback, escaped all Markdown report fields in `dashboard.html`, pinned GitHub Actions in `action.yml` to immutable commit SHAs, pinned PyInstaller in `build-exe.bat`, resolved frozen `dist/` default `"."` to the parent repository, and resolved `git`/`npm` executables via `shutil.which` without CWD lookup.

### Detection Accuracy Upgrades (`A1`–`A11`)
- Detected `builtins.exec(b64decode(...))`, variable-argument `render_template_string(tpl)` (MEDIUM), `os.getenv`/`from os import environ` exfiltration, `tarfile.extractall(members=...)` without safe `filter=`, scoped negation in `AGENTS.md`, word-boundary placeholder filtering in `generic-assign`, windowed specific secret scanning on lines >5KB, scanning of `.npmrc`/`.pypirc`/`.netrc`/`id_rsa`/`id_ed25519`/`deploy_key`/`credentials`/`*.pem`/`*.key`, GitHub Actions `toJSON(...)` and `script:` injection, Guardrails NFKD/Armenian/U+034F/leetspeak/word-order bypasses, and modern SaaS/AI tokens + en-dash/dot card separators in `guardrails.py`.

### Re-Audit Follow-Ups & Industry-Parity Improvements
- **Rule count:** 98 distinct detection rule IDs (88 in v1.0.0 plus 10 new token formats), excluding informational notices and per-package dependency CVE findings.
- **Residual hardening:** symlink/junction and special-file checks now also guard `requirements.txt`, `pubspec.lock`, `.aisecignore`, opt-in project `custom_rules.json`, and deploy-folder JSON sampling; AI-instruction "anchor near keyword" checks rewritten as a linear-time search (~18 ms → ~0.5 ms per 5 KB line); redacted Guardrails output keeps accents and Thai text, falling back to normalized redaction only when needed.
- **Secret scanning:** 10 new fixed-prefix token formats (GitHub fine-grained PAT, Slack webhook, Google OAuth client secret, Shopify, DigitalOcean, Linear, Doppler, xAI, Azure Storage account key, Mailchimp), also applied to Git history; `generic-assign` ignores template references (`${VAR}`, `{{VAR}}`, `$VAR`, `%(var)s`, `<placeholder>`, `ALL_CAPS_NAMES`) and low-variety filler; NUL-containing binaries are skipped.
- **SARIF 2.1.0:** per-rule `helpUri`, `fullDescription`, Markdown help, `security-severity`, `ruleIndex`, `%SRCROOT%` base URIs, stable `partialFingerprints`, `semanticVersion`, and invocation status.
- **CLI:** `--version`, `--help`, and fail-closed exit code `2` for a missing target, a refused scope, or `--staged` outside a Git repository.
- **Dashboard:** session cookie name scoped to the server port (several windows no longer log each other out), clearer session-expired page, and JSON error responses instead of dropped connections on any handler error.

## v1.0.0 (2026-12-01) — Initial Public Launch
- Initial release of **MurusGate** with 87 Zero-False-Positive Sniper rules, Read-Only HTML Remediation Reports, SARIF 2.1.0 export, Git Pre-Commit Gate, Local Dashboard + Quarantine Vault, and Global AI Guardrails (`guardrails.py`).
