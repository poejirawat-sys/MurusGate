# Changelog

All notable changes to **MurusGate** are documented in this file.

## v1.3.1 (2026-12-06) — Microsoft Store (MSIX) Support

Adds Windows MSIX packaging support so MurusGate can run cleanly from the read-only `WindowsApps` install folder. Scanner detection rules are unchanged from v1.3.0.

### Packaging & Dashboard
- **Writable user data folder:** `ai_sec_scan.user_data_dir()` detects packaged Windows MSIX apps (via `GetCurrentPackageFullName`, stdlib `ctypes` only) and stores `projects.json`, reports, scan history, and quarantine under `%LOCALAPPDATA%\MurusGate` (or `AISEC_HOME` when set). Source checkouts, standalone `.exe`, and `pip` installs keep their existing behavior.
- **Empty initial project list (MSIX):** packaged installs start with an empty project list instead of treating the install folder as the main project; the dashboard guides users to click **+ Add Project** and allows removing the first project as well.
- **MSIX build tooling & privacy policy:** added `msix/AppxManifest.xml`, `msix/assets/` logos, `build-msix.bat`, and `docs/privacy.html`.

## v1.3.0 (2026-12-04) — New Dashboard & AI Agent / Supply-Chain Rules

A redesigned dashboard with live scan activity, plus new static scanner rules and runtime guardrail checks for AI agent workflows, MCP servers, and supply-chain credential exfiltration.

### Dashboard
- **New layout:** findings come first in a tabbed workspace, with one main scan button, export menus, a Low card, and an optional light theme.
- **Live scan activity:** the dashboard shows what is being scanned (`GET /api/scan-progress`, same access checks as the other endpoints).
- **Honest status:** a project that was never scanned, or whose scan failed, no longer shows a score, "All Clear", or passed modules. The Markdown report and Telegram message follow the same rule.
- **Long scans:** the page no longer gives up after 90 seconds, and it picks up a running scan after a reload.
- **Readability:** fixed low-contrast text in the light theme and in Print / Save PDF.
- **Oversized requests:** the server reads the rejected body before answering 413, so clients see the error instead of a dropped connection.

### Scanner Behavior Changes
- **Payment webhook verification (`webhook-unverified-payment`):** now scoped per handler function (Python AST and JS/TS route blocks) instead of file-wide, and checks real `Webhook(` / `new Webhook(` calls, middleware arguments, decorators, and helper functions. A verified webhook handler no longer hides an unverified handler in the same file.
- **Credit card detection (`pdpa-credit-card` & Guardrails):** adds Luhn-validated Amex (15-digit `34`/`37`) and Discover (16-digit `6011`/`65`/`644-649`) detection. Bare ungrouped numbers require card context words to avoid flagging IMEIs or order IDs; published test cards for Amex/Discover report as `INFO`. Names such as `cardNumber` count as card context; `payment_id` does not. Visa and Mastercard behavior is unchanged.
- **Invisible Unicode in identifiers (`invisible-unicode-in-code`, MEDIUM):** complements `trojan-source-bidi-unicode` (CRITICAL) by flagging zero-width and directional marks (`U+200B`–`U+200F`, `U+061C`, `U+2060`, mid-file `U+FEFF`) inside code identifiers/keywords only, while skipping file-start BOM, strings, comments, and locale directories.

### New Scanner Rules & Runtime Guardrails
- **`gha-ai-agent-untrusted-input` (HIGH / MEDIUM):** detects untrusted GitHub Actions triggers (`issues`, `issue_comment`, `discussion`, `pull_request_target`) reaching AI agent actions or CLIs with write or unspecified permissions, using indentation-based job blocks and job-over-workflow `permissions` precedence (quiet on read-only/`permissions: {}`, `author_association` OWNER/MEMBER guards, and default `claude-code-action` setups unless opened via `allowed_non_write_users: "*"`).
- **`ai-sdk-credential-custom-endpoint` (MEDIUM) & runtime domain binding:** statically flags official provider API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) paired in the same client call with a literal non-official `base_url`/`baseURL`/`api_base` (quiet on env var URLs, localhost/private hosts, dummy local keys, Azure OpenAI, and Cloudflare AI Gateway). At runtime, `guardrails.check_tool_call(..., allowed_hosts=...)` enforces token-to-host binding for OpenAI, Anthropic, GitHub and Google tokens with exact/dot-suffix host matching. It checks where the request is really sent (URL arguments, `curl`/`wget` hosts with or without `https://`, proxies, `--resolve`), not links that only appear in the request body or notes. If you send an OpenAI-style key to your own gateway, pass its host in `allowed_hosts`.
- **`mcp-server-unauthenticated-network-transport` (HIGH / MEDIUM):** flags MCP servers (`FastMCP`, `@modelcontextprotocol/sdk`) exposing HTTP/SSE transport on `0.0.0.0`/`::` without authentication (HIGH) or on localhost without auth or Host/Origin DNS-rebinding guards (MEDIUM, e.g. CVE-2025-66416). Quiet on stdio, auth settings/middleware, and `TransportSecuritySettings` / `allowedHosts`.
- **`ai-comment-prompt-injection` (HIGH):** detects prompt-injection directives aimed at AI reviewers or scanners hidden inside code comments (skips AI instruction files already handled by `ai-agent-poisoned-instructions`). Wording such as "for example" or `noqa` lowers the finding to MEDIUM but never hides it.
- **`ai-tool-session-exfiltration` (HIGH) & runtime path blocking:** flags code that reads local AI coding tool credential/session paths (`~/.claude.json`, `.claude/.credentials.json`, `.claude/projects/`, `.codex/auth.json`, `.codex/config.toml`, `.gemini/oauth_creds.json`, and Claude/Cursor/ChatGPT desktop session stores) alongside outbound network calls, and blocks those paths in `guardrails.check_tool_call()` while still allowing `.claude/settings.json`, commands, and skills.
- **`npm-postinstall-or-require-exfiltration` (HIGH):** flags `package.json` install hooks that exfiltrate environment/credential data (without duplicating `supply-chain-npm-install-script`) and top-level JS/TS code (including top-level IIFEs) that sends whole `process.env` or `.npmrc`/`.aws/credentials` over the network (quiet on passing `process.env` to a child process, normal `fetch(..., {headers: {Authorization: process.env.KEY}})` and standard tools like `husky`, `prisma generate`, `node-gyp`).

## v1.2.4 (2026-12-03) — Second External Review Fixes

Fixes for issues confirmed from a second external code review. Each fix has a regression test (`V124-*` in `aisec_selftest_sniper.py`). Scanner detection rules are unchanged except where noted.

### Guardrails
- **Destructive shell:** `rm` is parsed like rm(1): options may appear anywhere and every operand is checked, so `rm -rf build /etc` and `rm /etc -rf` are blocked. `rm -rf ./build`, `rm -rf node_modules` and `git rm -r --cached .` are allowed.
- **SSRF:** hosts on public wildcard-DNS services (`127.0.0.1.nip.io`, `10-0-0-1.sslip.io`, `localtest.me`, …) and hostnames that embed a private or loopback IPv4 are blocked. No DNS lookup is made; callers that fetch arbitrary hosts should still pin the resolved IP.
- **Encoded prompt injection:** Base64 written in fullwidth characters, or split by zero-width characters, is decoded and checked.
- **PII redaction:** a 13-digit millisecond timestamp next to a time-like key (`"created_at": 1764000000006`) is no longer redacted as a Thai national ID (same rule the scanner already used).
- **Image exfiltration:** the numeric cache-buster exemption added in v1.2.3 is tightened from 32 to 20 digits.

### Scanner
- **Speed:** duplicate checks use an index instead of scanning every finding, so very large result sets stay linear (8,000 findings: 4.3 s → 1.0 s).
- **Custom rules:** `custom_rules.json` patterns that can backtrack catastrophically (ReDoS) or exceed 1,000 characters are not loaded; a `custom-rule-rejected` INFO finding explains why. Previously such a rule could hang the scan.
- **Flutter/Dart:** a failed Pub CVE lookup now reports `dependency-scan-skipped` instead of silently reporting no vulnerabilities.
- **Supabase RLS:** `users` and `public.users` are treated as the same table; other schemas (for example `auth.users`) stay distinct.

### Dashboard and scheduled scans
- **LOW severity:** the dashboard shows LOW findings with their own badge and filter, and scores them below MEDIUM.
- **One security score:** the CLI HTML report, the dashboard server and the dashboard page now use the same formula (per-rule cap). HTML report scores can differ from earlier versions (5 HIGH findings of one rule: 50 before, 70 now).
- **Quarantine:** findings for `uv.lock`, `poetry.lock`, `Cargo.lock` and `go.sum` can no longer be quarantined, and the page's protected-file list now matches the server's.
- **Guardrails playground:** a request body over 64 KB returns HTTP 413 instead of being checked as empty text and reported as clean.
- **pip installs:** `daily_scan.py` uses the same data folder as the dashboard (`AISEC_HOME`, default `~/.murusgate`), and the dashboard finds `dashboard.html` after `pip install --user`.
- **Telegram:** long daily-scan alerts are cut at a line boundary under Telegram's 4096-character limit, with a note saying how much was left out.

## v1.2.3 (2026-12-02) — External Review Fixes

Fixes for issues confirmed from an external code review of v1.2.2. Each fix has a regression test (`V123-*` in `aisec_selftest_sniper.py`).

- **Supabase RLS (false positive):** `ALTER TABLE "public"."users" DISABLE …` followed by `ALTER TABLE public.users ENABLE …` (or the reverse) is now recognized as the same table. Previously the different quoting made them look like two tables, which reported a CRITICAL finding even though RLS had been re-enabled, and showed a mangled table name (`public"."users`).
- **Guardrails (false positive):** Markdown images whose query value is purely numeric and at most 32 digits (cache-busters and timestamps such as `?v=1700000000123`) are no longer redacted as exfiltration. Encoded values, values that mix digits and letters, and numeric values longer than 32 digits are still blocked, whatever the parameter name.
- **SQL injection (false negative):** f-string queries that start with a `/* … */` comment or optimizer hint (for example `f"/* trace */ SELECT … FROM t WHERE id = {x}"`) are now reported.
- **Python 3.10 lockfiles:** the fallback parser for `uv.lock` / `poetry.lock` / `Cargo.lock` now accepts TOML single-quoted (literal) strings, so those packages are no longer skipped in OSV checks on Python 3.10.
- **Git history scan (robustness):** `git log -p` output is now read with an 8 MB cap instead of being loaded into memory in full, so a repository with very large text commits cannot make the scan use excessive memory.

## v1.2.2 (2026-12-02) — Marketplace Metadata Fix

- **GitHub Marketplace:** shortened the `action.yml` description to 116 characters. v1.2.1's reworded description was 128 characters, over the Marketplace limit of 124, so v1.2.1 could not be published to the Marketplace. Use v1.2.2; it contains every v1.2.1 change below.
- **Release check:** new required release test `R-M7` verifies `action.yml` meets Marketplace metadata rules (description under 125 characters, name, branding icon and color) before a tag is cut.

## v1.2.1 (2026-12-02) — Real-World Accuracy & Speed Release

Validated against 15 popular open-source repositories (Flask, FastAPI, Express, Next.js Commerce, NestJS, Django's website, Docker awesome-compose, Kubernetes examples, Terraform AWS modules, and more). Blocking findings (CRITICAL + HIGH) dropped from **260 to 50**, and every remaining blocking finding matches its rule's intent. Total scan time dropped by more than half; FastAPI went from 193 s to about 23 s.

### False positives removed
- **SQL injection:** requires real SQL structure (`SELECT … FROM`, `INSERT INTO`, `UPDATE x SET`, `DELETE FROM`), so messages like `f"delete file {name}"` are not reported; f-strings that only interpolate ALL_CAPS constants are ignored.
- **Thai national ID / cards:** digit runs inside hex hashes and identifiers are ignored, and 13-digit millisecond timestamps next to time keys (`"when":`, `created_at`) are not IDs.
- **Hardcoded secrets (`generic-assign`):** skips reference names (`secretName`, `password_file`, `token_type`), names marked fake/example, file-path values, and well-known default passwords; all-lowercase word labels (`parser-secret`) are reported as LOW.
- **Placeholders:** `your-…` / `your_…` prefixes and `<placeholder>` values are never treated as secrets.
- **Database URIs:** `${VAR}`, `{VAR}`, and `<password>` templates are skipped (also in Git history); literal passwords on container/local hosts are HIGH instead of CRITICAL.
- **YAML:** MkDocs `!!python/name:` formatter references are allowed in `mkdocs.yml`.
- **Python:** `__import__(variable)` plugin loading is LOW; `jinja2.Template(var)` is not flagged (request input still is, as HIGH); config examples inside docstrings are ignored by line rules; `print()` text that only mentions a variable name is not a secret leak.
- **Docker:** `COPY . .` severity follows what is inside the Dockerfile's own build context (`.env` → HIGH, `.git` → MEDIUM, otherwise LOW).
- **GitHub Actions:** `pull_request_target` is CRITICAL only when PR code is checked out; write permissions alone are MEDIUM (review).
- **Docs, examples, and tests:** findings in `docs/`, `examples/`, `samples/`, `_archived/`, and test folders are one level lower and labelled `[Example/Docs]` or `[Test]`; fixed-format credentials keep full severity everywhere.

### Speed
- Secret patterns use a literal pre-check per line before running regexes; all rule regexes are precompiled; directory resolution is cached per scan; Python files are parsed once.

### Project
- Marketing wording changed from "Zero-FP" to "high-precision"; added `SECURITY.md` (private vulnerability reporting) and Dependabot for GitHub Actions.

## v1.2.0 (2026-12-02) — Full-Stack Blind-Spot Coverage, Kill-Chain Sniper Engine & DX Release

### Tier 1 Zero-FP High-Confidence Rules
- **Supabase `service_role` JWT Decoder (`supabase-service-role-jwt`):** Pure-Python Base64URL JWT payload inspection catches exposed `service_role` keys (`CRITICAL`) across files, Git history, and `guardrails.py` while ignoring public `anon` JWTs with 0 FP.
- **12 Modern Fixed-Prefix Secret Formats:** Added OpenRouter (`sk-or-v1-`), Perplexity (`pplx-`), Replicate (`r8_`), Resend (`re_`), Supabase PAT (`sbp_`), PlanetScale (`pscale_tkn_`/`pscale_pw_`), PostHog Personal API Key (`phx_`, explicitly excluding public `phc_`), HashiCorp Vault (`hvs.`), Databricks (`dapi`), Omise Live Secret Key (`skey_live_`, excluding `skey_test_`), age secret keys (`AGE-SECRET-KEY-1`), and AWS STS session keys (`ASIA`), plus GCP Service Account JSON detection (`gcp-service-account-json`).
- **Cloud, Container, Mobile, Desktop & Framework Footguns:** Added Supabase permissive write RLS policy detection (`config-supabase-rls-permissive-write`, ignoring `FOR SELECT`), expanded client-bundle secret prefixes (`EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`), sensitive infra/signing file checks (`terraform.tfstate`, `firebase-adminsdk-*.json`, `.pgpass`, `kubeconfig`, `*.keystore`, `*.p12`, `AuthKey_*.p8`), `NODE_TLS_REJECT_UNAUTHORIZED=0` / `PYTHONHTTPSVERIFY=0`, Electron insecure `webPreferences`, Tauri `csp: null` / wildcard `fs.scope`, Android `debuggable`/`usesCleartextTraffic`/WebView `handler.proceed()`, iOS ATS `NSAllowsArbitraryLoads`, Express root `express.static('.' | __dirname)`, Django `django-insecure-` / `ALLOWED_HOSTS=['*']`, Flask `app.run(host='0.0.0.0', debug=True)`, Next.js `dangerouslyAllowSVG` without CSP, PyTorch `torch.load()` without `weights_only=True`, Terraform wildcard IAM & publicly accessible RDS, Kubernetes insecure `securityContext` & dangerous capabilities, Cloudflare `wrangler.toml` plaintext secrets under `[vars]`, and Trojan Source BiDi/TAG Unicode (`CVE-2021-42574`) across all source languages.

### Tier 2 Anti-FP Context-Scoped Rules (8 Rules)
- Added `webhook-unverified-payment` (`MEDIUM`), `nosql-mass-assignment-req-body` (`HIGH` auth bypass / `MEDIUM` write, skipping Zod/Joi/destructured code), `auth-jwt-hardcoded-secret` (Python AST + JS literal & env fallback, skipping tests), `auth-cookie-insecure-flags` (auth/session cookie context + literal `false` only), `docker-copy-missing-dockerignore` (checks `.dockerignore` whitelist / `.env` & `.git` coverage), `cicd-gha-unpinned-third-party-action` (`MEDIUM`/`LOW`, skipping `actions/*`, `github/*`, and 40-hex SHAs), and `code-redos-evil-regex` (pure-Python linear-time structural regex parser that ignores delimited safe groups like `([a-z]+,)+`).

### Tier 3 Attacker Kill-Chain Sniper Rules (4 Rules)
- **`js-prototype-pollution-unsafe-merge`:** Brace-balanced JS/TS function block analyzer requiring recursive merge, dotted-path traversal, or direct 2-level untrusted write AND absence of `__proto__`/`constructor`/`prototype` guards (1-level loops and guarded merges produce 0 FP).
- **`crypto-timing-attack-signature`:** Python AST tracking of `hmac.*` digests / webhook signature headers into non-constant-time `==`/`!=` (plus JS/Go/PHP HMAC context checks), explicitly ignoring empty-string/`None`/`null`/`len()` checks.
- **`ai-llm-output-unsafe-sink` (OWASP LLM05):** Tracks verified LLM SDK outputs (`.choices[0].message.content`, `.content[0].text`, `.output_text`, SDK calls) flowing into `exec`/`eval`/SQL/unsanitized HTML sinks while ignoring sanitized outputs and non-LLM code.
- **`supply-chain-python-setup-backdoor` (NON-SUPPRESSIBLE):** Python AST malware kill-chain detector specifically for `setup.py` (install hooks with network + credential harvesting, obfuscated exec, download-and-execute) while leaving normal `cmake`/`git describe` builds at 0 FP.

### Python AST Taint, Lockfile SCA, CWE/OWASP, Guardrails & CLI DX
- **Python Intra-Procedural AST Taint (Lite):** Tracks dynamically constructed SQL strings and `request.*` user inputs across lines inside functions into `execute()`, `render_template_string()`, `os.system()`, and `eval()`/`exec()`.
- **Expanded Pure-Python OSV.dev Lockfiles:** Added zero-dependency parsers for `uv.lock`, `poetry.lock`, `Cargo.lock`, and `go.sum` (Python 3.10+ compatible).
- **CLI Ergonomics & Standards:** Added `--baseline`, `--write-baseline`, `--diff BASE_REF`, `--offline`, `--format json|text|compact` (pure pipeable JSON on stdout), `--list-rules`, `--explain RULE_ID`, CWE & OWASP Top 10 / OWASP LLM Top 10 tags in SARIF 2.1.0 & HTML reports, and GitHub Job Summary Markdown tables in `action.yml`.
- **Guardrails v1.2.0 (`guardrails.py`):** Added Base64-encoded prompt injection decoding, `check_tool_call()` runtime SSRF/path-traversal/shell protection for AI agents, `wrap_untrusted_context()` RAG delimiter sanitizer, and redaction for all new secret formats + Supabase `service_role` JWTs.

### Pre-Release Audit Fixes
- **DoS:** JS/TS function-block extraction is now linear (bounded parameter lists and a single brace-matching pass); a 117 KB file of `a(` went from 4.1 s to 0.4 s, and unbalanced input no longer rescans the file.
- **False positives removed:** prototype-pollution merge now requires the recursion to descend into the written object (clone/flatten helpers are clean); emoji subdivision flags are no longer Trojan Source or poisoned AI instructions; plain `hashlib` checksums are no longer timing attacks; Terraform wildcard admin requires `Action "*"` and `Resource "*"` in the same allow statement (also covering `jsonencode`); `setup.py` backdoor detection requires credential/host data to flow into a request instead of mere co-occurrence; `.dockerignore` entries are glob-matched (`.git*`, `/.env*`); keystores under test fixtures are `INFO`; SQL built only from ALL_CAPS constants is ignored and each dynamic query is reported once; insecure-cookie checks require cookie/session context; the ReDoS analyzer no longer flags `(.|\n)*` and now catches `(\d|\d\d)+` and `(.*a){12}`.
- **Guardrails bypasses closed:** SSRF via decimal/hex/octal/short IPv4, trailing-dot hosts, `dict://`, and scheme-less hosts; `rm` flags in any order and `--no-preserve-root`; downloads piped into Python/Perl/Node/`iex`; `/proc/self/environ`, Kubernetes service-account tokens, cloud CLI credentials, and URL-encoded traversal; Base64 payloads over 512 characters or behind decoy tokens; and spoofed delimiters with whitespace or attributes.
- **Gate correctness:** `--baseline` keys now include an occurrence index, so a new identical finding is never hidden by an old one; `--staged` and `--diff` work when the target is a repository subfolder (`--relative`), `--diff` includes new untracked files and always treats its argument as a revision.
- **Accuracy & reporting:** `torch.load()` without `weights_only` is `MEDIUM` (PyTorch 2.6+ defaults to safe loading) and `weights_only=False` is `HIGH`; RDS exposure and Tauri filesystem scope have their own rule IDs (`terraform-rds-publicly-accessible`, `tauri-fs-scope-wildcard`); the Action's job summary escapes Markdown/HTML in finding text.
- **CI:** Ubuntu and Windows self-tests run on every push; macOS runs weekly and on demand (`selftest-macos.yml`) so runner queues never fail a push; all workflow and Action dependencies are pinned to Node 24 releases (`checkout` v7.0.1, `setup-python` v7.1.0, `upload-artifact` v7.0.2).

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
