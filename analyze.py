"""Offline sign-in triage. No network calls or raw-line logging."""
import argparse
import csv
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path


def analyze(stream, threshold=3, minutes=5):
    if min(threshold, minutes) < 1:
        raise ValueError("threshold and window must be positive")
    window = timedelta(minutes=minutes)
    reader = csv.DictReader(stream, strict=True)
    if reader.fieldnames != ["time", "account", "ip", "result"]:
        raise ValueError("expected CSV header: time,account,ip,result")
    events, rejected = [], []
    for row in reader:
        try:
            stamp = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
            account = row["account"].strip()
            source = str(ip_address(row["ip"]))
            result = row["result"]
            if (None in row or not stamp.tzinfo or not account
                    or result not in {"failure", "success"}):
                raise ValueError
            events.append((stamp.astimezone(timezone.utc), account, source, result))
        except (ValueError, TypeError, AttributeError, OverflowError):
            rejected.append(reader.line_num)

    queues = defaultdict(deque)
    findings = []
    for stamp, account, source, result in sorted(events, key=lambda event: event[0]):
        recent = queues[account]
        while recent and stamp - recent[0][0] > window:
            recent.popleft()
        if result == "failure":
            recent.append((stamp, source))
            continue
        if len(recent) >= threshold:
            sources = sorted({ip for _, ip in recent})
            findings.append(dict(time=stamp.isoformat(), account=account,
                                 failures=len(recent), failure_ips=sources,
                                 success_ip=source, new_source=source not in sources))
        recent.clear()
    return dict(valid=len(events), rejected_lines=rejected, findings=findings)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--minutes", type=int, default=5)
    args = parser.parse_args()
    try:
        with args.csv.open(encoding="utf-8-sig", newline="") as stream:
            report = analyze(stream, args.threshold, args.minutes)
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, csv.Error, OverflowError) as error:
        parser.error(str(error))
