# SSH Threat Detector

A small Python tool that reads Linux `auth.log` files and detects SSH brute force activity.

## What it detects

| Alert | Condition | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force attempt | 5 failed logins from one IP within 120 seconds | HIGH | T1110 |
| Login succeeded after brute force | A successful login from that IP while the failures are still in the window | CRITICAL | T1078 |

## Usage

Python 3.9 or newer, no external libraries.

```bash
python detector.py sample_auth.log --year 2026
python -m unittest
```

`--threshold` and `--window` change the detection limits.

## Limitations

- Tested with sample log lines only, not yet against a live attack.
- Slow attacks (below the threshold inside the window) are not detected.
- Attempts spread across many IP addresses are not correlated.
- Compressed "message repeated N times" lines are not counted.
- Traditional syslog timestamps have no year, so logs that cross New Year are not handled.
- A user who mistypes a password several times can cause a false positive.

## How it was built

The first version was written with help from an AI assistant.
