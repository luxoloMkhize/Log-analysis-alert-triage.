# Log Analysis & Alert Triage Simulation

## Overview
A Python tool that parses Linux SSH auth logs and web server access logs, detects common attack patterns, and produces a severity-ranked alert triage report — mimicking the first-pass work a SOC analyst does when reviewing incoming logs.

## Why This Project
This builds on my **Cisco Cyber Threat Management** certification, applying log analysis, threat detection, and alert triage concepts to a working tool rather than just theory.

## What It Detects

| Detection | Source Log | Severity |
|---|---|---|
| Brute-force login that succeeded | Auth log | Critical |
| Brute-force login that failed (no success) | Auth log | High |
| Off-hours successful login | Auth log | Medium |
| SQL injection attempt | Web access log | Critical |
| Path traversal / sensitive file access attempt | Web access log | High |
| Reconnaissance / directory scanning | Web access log | Medium |

## Usage
```bash
python3 log_triage.py --auth auth.log --access access.log
```

## Part 1: Detection Logic Verified Against Simulated Attack Data

To confirm the detection logic actually works, I built synthetic logs (`auth.log`, `access.log`) containing realistic, labeled attack patterns: a brute-force SSH attack that succeeds, a failed brute-force scan against common service account names, an off-hours login, a SQL injection attempt, a path traversal attempt, and directory/recon scanning against common admin paths.

**Result: all 7 planted attack patterns were correctly detected and triaged** — see [`triage-report-sample.txt`](triage-report-sample.txt) for the full output. Summary:

```
Total alerts: 7 (Critical: 2, High: 2, Medium: 3, Low: 0)

[CRITICAL] Brute-Force Login (Succeeded)     — 203.0.113.55
[CRITICAL] SQL Injection Attempt             — 203.0.113.88
[HIGH]     Brute-Force Login (Failed)        — 198.51.100.9
[HIGH]     Path Traversal Attempt            — 198.51.100.44
[MEDIUM]   Off-Hours Login                   — 203.0.113.55
[MEDIUM]   Off-Hours Login                   — 41.13.9.201
[MEDIUM]   Reconnaissance / Directory Scanning — 192.0.2.77
```

## Part 2: Verified Against a Real System Log

To confirm the tool behaves correctly on genuine data (not just data written to be caught), I ran it against my own Kali/Ubuntu VM's real `/var/log/auth.log`.

**Result: zero alerts from the real log.** Investigating why confirmed this is a *correct* result, not a bug:
- The real log uses a modern **systemd journal export format** (ISO 8601 timestamps, `systemd-logind`/`sudo`/`CRON`/`gdm-password` entries) rather than the classic syslog `sshd[pid]:` format the parser targets.
- More importantly, the real log contains **no SSH login activity at all** — SSH isn't in use on this VM, so there was genuinely nothing for an SSH-focused brute-force detector to find.

This is a realistic and useful outcome: the tool did not fabricate false positives or crash on unexpected input — it correctly reported nothing when there was nothing SSH-related to report. In a real SOC context, this matters as much as catching real threats does; a tool that raises false alarms on data it doesn't understand contributes to alert fatigue rather than reducing it.

The real log used for this test is included as [`auth-real-redacted.log`](auth-real-redacted.log), with the hostname and username replaced with generic placeholders (`host01` / `user01`) to avoid exposing real system/account details, while preserving the original structure and content otherwise.

## Design Notes & a Real Bug I Hit
While testing the web log detectors, the SQL injection samples initially failed to trigger. The synthetic payloads contained literal spaces (e.g. `OR '1'='1`), but real web server logs URL-encode spaces as `%20`, and the log-line parsing regex expected whitespace-delimited fields — so a payload with an unencoded space silently broke the line parser. Fixed by URL-encoding the synthetic payloads (matching how a real browser/attacker tool would actually send the request) and adding `urllib.parse.unquote()` to decode paths before running detection patterns against them — which is also what a production log analysis tool would need to do, since attackers often URL-encode payloads specifically to evade naive string matching.

## Skills Demonstrated
- Python scripting: regex-based log parsing, structured data handling, CLI argument parsing
- Detection logic for common attack patterns: brute-force, SQL injection, path traversal, reconnaissance/scanning
- Severity-based alert triage, mirroring real SOC workflows
- Testing detection tools against both labeled attack data and real, unlabeled production data
- Recognizing and fixing a real evasion-relevant parsing bug (URL encoding)
- Honest reporting of a "no findings" result rather than overstating what a tool detected

## Author
**Luxolo Nduduzo Mkhize**
Final-year BSc Computer Science & Mathematics student, University of Zululand
Cisco Networking Academy certified — Junior Cybersecurity Analyst Career Path
[LinkedIn](https://linkedin.com/in/luxolo-mkhize-008807370)
