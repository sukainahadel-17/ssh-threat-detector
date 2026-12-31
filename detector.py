#!/usr/bin/env python3
"""Detect SSH brute force activity in Linux auth.log files."""

import argparse
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

# Matches both timestamp styles:
#   Dec 31 21:00:01                    (traditional syslog)
#   2026-12-31T21:00:01.123456+03:00   (newer Linux releases)
LINE_PATTERN = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d) "
    r"\S+ sshd(?:-session)?\[\d+\]: "
    r"(?P<status>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2(?::.*)?$"
)


def parse_line(line, year):
    """Return a dict for a login event, or None for any other line."""
    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None

    raw_time = match["time"]
    if raw_time[0].isdigit():
        time = datetime.fromisoformat(raw_time).replace(tzinfo=None)
    else:
        # Traditional syslog has no year, so we add it ourselves.
        time = datetime.strptime(f"{year} {raw_time}", "%Y %b %d %H:%M:%S")

    return {"time": time, "user": match["user"],
            "ip": match["ip"], "status": match["status"]}


def detect(events, threshold=5, window_seconds=120):
    """Return a list of alerts, using a sliding time window per source IP."""
    window = timedelta(seconds=window_seconds)
    failures = defaultdict(deque)  # ip -> recent failed events
    reported = set()               # ips already reported in this burst
    alerts = []

    for event in sorted(events, key=lambda e: e["time"]):
        ip = event["ip"]
        recent = failures[ip]

        # Forget failures that are older than the window.
        while recent and event["time"] - recent[0]["time"] > window:
            recent.popleft()
        if len(recent) < threshold:
            reported.discard(ip)

        if event["status"] == "Failed":
            recent.append(event)
            if len(recent) >= threshold and ip not in reported:
                reported.add(ip)
                alerts.append(make_alert("HIGH", "Brute force attempt",
                                         "T1110 Brute Force", event, recent))
        elif len(recent) >= threshold:
            alerts.append(make_alert("CRITICAL", "Login succeeded after brute force",
                                     "T1078 Valid Accounts", event, recent))
    return alerts


def make_alert(severity, title, technique, event, recent):
    return {
        "severity": severity,
        "title": title,
        "technique": technique,
        "ip": event["ip"],
        "time": event["time"],
        "failed_count": len(recent),
        "users": sorted({e["user"] for e in recent} | {event["user"]}),
    }


def format_alert(alert):
    return (f"[{alert['severity']}] {alert['title']}\n"
            f"  Time:            {alert['time']}\n"
            f"  Source IP:       {alert['ip']}\n"
            f"  Failed attempts: {alert['failed_count']}\n"
            f"  Users targeted:  {', '.join(alert['users'])}\n"
            f"  MITRE ATT&CK:    {alert['technique']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", help="path to an auth.log file")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed attempts that trigger an alert (default: 5)")
    parser.add_argument("--window", type=int, default=120,
                        help="time window in seconds (default: 120)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year of the log, for traditional timestamps")
    args = parser.parse_args()

    with open(args.logfile, encoding="utf-8", errors="replace") as f:
        events = [e for e in (parse_line(line, args.year) for line in f) if e]

    alerts = detect(events, args.threshold, args.window)
    print(f"Parsed {len(events)} login events, raised {len(alerts)} alert(s).")
    for alert in alerts:
        print()
        print(format_alert(alert))


if __name__ == "__main__":
    main()
