# Security Log Analyzer

**Python · CSV → JSON · Offline triage**

Did a successful sign-in follow a burst of failures on the same account? This CLI turns the [profile exercise](https://github.com/ngoan17102000-hash) into a reproducible investigation. It reports evidence and leaves the identity question open.

## Reproduce the example

Run from the project directory with Python 3.9+ and the standard library.

```sh
python3 analyze.py sample.csv
python3 analyze.py sample.csv --threshold 4 --minutes 5
python3 -m unittest -v
```

| Observation | Default run |
|---|---|
| Accepted events | 5 across two accounts |
| Account of interest | alex |
| Failures | 3 from 192.0.2.14 |
| Success | 09:41:23 UTC from 192.0.2.81 |
| New source in this window | true |

Increasing the threshold to four produces no findings. Compare the device and MFA records before escalating. A change of network could also explain the new address.

## How the rule works

1. Read the exact header `time,account,ip,result`. Use ISO 8601 timestamps with offsets, IPv4 or IPv6 addresses, and `failure` or `success`. Invalid records appear in `rejected_lines`. Invalid headers and malformed CSV syntax stop the run.
2. Sort by UTC timestamp, preserving input order for ties. Keep a queue per case-sensitive account. The five-minute boundary is inclusive.
3. On success, emit a finding if the threshold is met, then reset that account's queue. The new-source flag compares only with failures in that window.

The full batch is sorted in memory. Duplicate input rows count twice. Use synthetic or redacted files and keep reports private when they contain identifiers.

**Related work** · [Signal Desk](https://github.com/ngoan17102000-hash/cybersecurity-dashboard) illustrates a similar event in an independent demo dataset.
