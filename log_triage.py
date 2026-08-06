#!/usr/bin/env python3
"""
log_triage.py
Parses Linux auth logs and web server access logs, detects suspicious
patterns, and produces a severity-ranked alert triage report.

Usage:
    python3 log_triage.py --auth auth.log --access access.log
"""

import re
import argparse
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote

# ---------- Severity levels ----------
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

BRUTE_FORCE_THRESHOLD = 5      # failed logins from one IP to trigger an alert
SCAN_THRESHOLD = 5             # distinct paths/ports from one IP to flag as scanning
OFF_HOURS_START = 22           # 22:00
OFF_HOURS_END = 6              # 06:00


class Alert:
    def __init__(self, severity, category, source, summary, evidence):
        self.severity = severity
        self.category = category
        self.source = source
        self.summary = summary
        self.evidence = evidence

    def __repr__(self):
        return f"[{self.severity}] {self.category} — {self.summary}"


def parse_auth_log(path):
    """Parse SSH auth log lines into structured events."""
    events = []
    pattern = re.compile(
        r"^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"\S+\s+sshd\[\d+\]:\s+(?P<msg>.+)$"
    )
    fail_pattern = re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
    success_pattern = re.compile(r"Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")

    with open(path) as f:
        for line in f:
            m = pattern.match(line.strip())
            if not m:
                continue
            msg = m.group("msg")
            timestamp_str = f"{m.group('month')} {m.group('day')} {m.group('time')}"

            fail_m = fail_pattern.search(msg)
            success_m = success_pattern.search(msg)

            if fail_m:
                events.append({
                    "type": "auth_fail",
                    "user": fail_m.group("user"),
                    "ip": fail_m.group("ip"),
                    "time": timestamp_str,
                    "raw": line.strip(),
                })
            elif success_m:
                events.append({
                    "type": "auth_success",
                    "user": success_m.group("user"),
                    "ip": success_m.group("ip"),
                    "time": timestamp_str,
                    "raw": line.strip(),
                })
    return events


def parse_access_log(path):
    """Parse web server access log lines into structured events."""
    events = []
    pattern = re.compile(
        r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<time>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<size>\d+)'
    )
    with open(path) as f:
        for line in f:
            m = pattern.match(line.strip())
            if not m:
                continue
            events.append({
                "ip": m.group("ip"),
                "time": m.group("time"),
                "method": m.group("method"),
                "path": unquote(m.group("path")),
                "status": int(m.group("status")),
                "raw": line.strip(),
            })
    return events


def detect_brute_force(auth_events):
    """Flag IPs with repeated failed logins, especially followed by success."""
    alerts = []
    fails_by_ip = defaultdict(list)
    success_by_ip = defaultdict(list)

    for e in auth_events:
        if e["type"] == "auth_fail":
            fails_by_ip[e["ip"]].append(e)
        elif e["type"] == "auth_success":
            success_by_ip[e["ip"]].append(e)

    for ip, fails in fails_by_ip.items():
        if len(fails) >= BRUTE_FORCE_THRESHOLD:
            evidence = [e["raw"] for e in fails[:5]]
            if ip in success_by_ip:
                alerts.append(Alert(
                    CRITICAL, "Brute-Force Login (Succeeded)", ip,
                    f"{len(fails)} failed login attempts from {ip}, followed by a SUCCESSFUL login. "
                    f"This indicates the attacker likely gained access.",
                    evidence + [e["raw"] for e in success_by_ip[ip][:1]]
                ))
            else:
                alerts.append(Alert(
                    HIGH, "Brute-Force Login (Failed)", ip,
                    f"{len(fails)} failed login attempts from {ip} with no successful login observed.",
                    evidence
                ))
    return alerts


def detect_off_hours_logins(auth_events):
    """Flag successful logins outside normal business hours."""
    alerts = []
    for e in auth_events:
        if e["type"] != "auth_success":
            continue
        try:
            hour = int(e["time"].split()[-1].split(":")[0])
        except (IndexError, ValueError):
            continue
        if hour >= OFF_HOURS_START or hour < OFF_HOURS_END:
            alerts.append(Alert(
                MEDIUM, "Off-Hours Login", e["ip"],
                f"Successful login for user '{e['user']}' from {e['ip']} at {e['time']} — outside normal business hours.",
                [e["raw"]]
            ))
    return alerts


def detect_sqli(access_events):
    """Flag requests containing common SQL injection patterns."""
    alerts = []
    sqli_pattern = re.compile(r"(\bOR\b\s+'?1'?='?1|UNION\s+SELECT|DROP\s+TABLE|--|;\s*--)", re.IGNORECASE)
    grouped = defaultdict(list)
    for e in access_events:
        if sqli_pattern.search(e["path"]):
            grouped[e["ip"]].append(e)

    for ip, events in grouped.items():
        alerts.append(Alert(
            CRITICAL, "SQL Injection Attempt", ip,
            f"{len(events)} request(s) from {ip} containing SQL injection patterns "
            f"(e.g. UNION SELECT, OR 1=1, DROP TABLE).",
            [e["raw"] for e in events]
        ))
    return alerts


def detect_path_traversal(access_events):
    """Flag requests attempting directory/path traversal."""
    alerts = []
    traversal_pattern = re.compile(r"\.\./|etc/passwd|etc/shadow|win\.ini")
    grouped = defaultdict(list)
    for e in access_events:
        if traversal_pattern.search(e["path"]):
            grouped[e["ip"]].append(e)

    for ip, events in grouped.items():
        alerts.append(Alert(
            HIGH, "Path Traversal Attempt", ip,
            f"{len(events)} request(s) from {ip} attempting to access files outside the web root "
            f"(directory traversal / sensitive file access).",
            [e["raw"] for e in events]
        ))
    return alerts


def detect_scanning(access_events):
    """Flag IPs hitting many distinct paths in rapid succession (recon/scanning)."""
    alerts = []
    paths_by_ip = defaultdict(set)
    events_by_ip = defaultdict(list)

    for e in access_events:
        paths_by_ip[e["ip"]].add(e["path"])
        events_by_ip[e["ip"]].append(e)

    for ip, paths in paths_by_ip.items():
        not_found = [e for e in events_by_ip[ip] if e["status"] == 404]
        if len(paths) >= SCAN_THRESHOLD and len(not_found) >= SCAN_THRESHOLD:
            alerts.append(Alert(
                MEDIUM, "Reconnaissance / Directory Scanning", ip,
                f"{ip} requested {len(paths)} distinct paths in quick succession, "
                f"{len(not_found)} of which returned 404 — consistent with automated scanning "
                f"for admin panels, config files, or backups.",
                [e["raw"] for e in not_found[:6]]
            ))
    return alerts


def print_report(alerts):
    alerts.sort(key=lambda a: SEVERITY_ORDER[a.severity])

    print("=" * 70)
    print("  SOC ALERT TRIAGE REPORT")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

    if not alerts:
        print("\nNo suspicious activity detected.")
        return

    counts = defaultdict(int)
    for a in alerts:
        counts[a.severity] += 1

    print(f"\nTotal alerts: {len(alerts)}  "
          f"(Critical: {counts[CRITICAL]}, High: {counts[HIGH]}, "
          f"Medium: {counts[MEDIUM]}, Low: {counts[LOW]})\n")

    for i, alert in enumerate(alerts, 1):
        print(f"--- Alert {i} " + "-" * 50)
        print(f"Severity : {alert.severity}")
        print(f"Category : {alert.category}")
        print(f"Source   : {alert.source}")
        print(f"Summary  : {alert.summary}")
        print("Evidence :")
        for line in alert.evidence:
            print(f"    {line}")
        print()


def main():
    parser = argparse.ArgumentParser(description="SOC log analysis and alert triage simulator")
    parser.add_argument("--auth", help="Path to auth log file", default="auth.log")
    parser.add_argument("--access", help="Path to web access log file", default="access.log")
    args = parser.parse_args()

    auth_events = parse_auth_log(args.auth)
    access_events = parse_access_log(args.access)

    alerts = []
    alerts += detect_brute_force(auth_events)
    alerts += detect_off_hours_logins(auth_events)
    alerts += detect_sqli(access_events)
    alerts += detect_path_traversal(access_events)
    alerts += detect_scanning(access_events)

    print_report(alerts)


if __name__ == "__main__":
    main()
