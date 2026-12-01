# Changelog

All notable changes to **MurusGate** are documented in this file.

## v1.0.0 (2026-12-01) — Initial Public Launch

### Core Security Engine
- **87 Zero-False-Positive Sniper Rules:** Covers hardcoded SaaS/AI tokens (OpenAI, Anthropic, AWS, GCP, Azure, GitHub, Stripe, HuggingFace, GitLab, SendGrid, Twilio, npm, PyPI, Groq, Discord), classic web/crypto/deserialization flaws (AST-based Zip Slip & SSTI, weak PRNG, plaintext secret logging, unsafe YAML/binary deserialization, PHP unserialize/LFI, Go TLS/SQLi), Cloud/Docker/Kubernetes/Terraform IaC misconfigurations, and 2026 AI agent supply-chain attacks (`ai-agent-poisoned-instructions`, `ai-skill-binary-sideload`).
- **Strictly Project-Folder Scoped & Read-Only:** Refuses to scan OS system directories (`/etc`, `/usr`, `/var`, `C:\Windows`) or entire drives/home folders, never modifies target source code, and never reads `.env` file contents.
- **Read-Only HTML Remediation Reports & SARIF 2.1.0 Export:** Prioritized findings with Before/After fix playbooks (verified 0 findings on every `"after"` snippet) and native GitHub Code Scanning SARIF output.
- **Git Pre-Commit Gate & GitHub Action (`action.yml`):** Monorepo-safe `--staged` scanning (`--relative`), `shlex.quote()` hook generation, and zero-dependency CI/CD execution on Python 3.10+.
- **Local Dashboard, Quarantine & Runtime Guardrails (`guardrails.py`):** Local-only web dashboard with Prototype Pollution protection, SHA-256 verified Quarantine restore/delete, and Unicode/homoglyph-hardened AI prompt-injection & DLP guardrails.

### Hardening & Verification
- Isolated `npm audit` execution inside a temporary copy of `package.json`/lockfile with `NODE_OPTIONS` scrubbed to block untrusted `.npmrc` RCE.
- Hardened Git invocations (`GIT_CONFIG_GLOBAL=os.devnull`, `--no-show-signature`, `diff.external=`, `core.pager=cat`).
- 100% pass across all verification suites (Release Self-Test, 93-case Sniper & Security Suite, 39-case Regression Suite, 17-case Guardrails Suite, and Self-Scan with `--fail-on HIGH`).
