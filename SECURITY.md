# Security Policy

MurusGate is a security tool, so we treat vulnerabilities in MurusGate itself with high priority.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.2.x   | Yes       |
| 1.1.x   | Security fixes only, until 2027-03-01 |
| < 1.1   | No        |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security problems.**

Report privately through GitHub's private vulnerability reporting:

1. Go to <https://github.com/poejirawat-sys/MurusGate/security/advisories/new>.
2. Describe the issue, the affected version, and steps or a proof of concept to reproduce it.

What to expect:

- An acknowledgement within **3 business days**.
- An initial assessment (severity and whether we can reproduce it) within **7 days**.
- A fix or mitigation plan for confirmed issues, with credit in the release notes if you would like it.

## Scope

In scope:

- `ai_sec_scan.py` (the scanner and CLI), including anything that lets a scanned repository execute code, read files outside the project folder, hang or crash the scan, or hide findings it should report.
- `dashboard_server.py` / `dashboard.html` (the local dashboard and Quarantine), including authentication, CSRF/XSS, and file-handling bypasses.
- `guardrails.py` (runtime AI guardrails), including prompt-injection, DLP, SSRF, path, and shell-filter bypasses.
- `action.yml` (the GitHub Action) and the released `MurusGate.exe`.

Out of scope:

- False positives or missed detections that are not security bypasses. Please open a normal issue for these; they are very welcome.
- Findings that require an attacker who already controls your machine or your GitHub account.

## Safe Harbor

We will not pursue legal action against good-faith research that follows this policy, avoids privacy violations and service disruption, and gives us reasonable time to fix the issue before public disclosure.
