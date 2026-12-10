---
phase: 02-c2-beaconing
status: passed
verified: 2026-12-10
---

# Module 2 Verification

| Check | Result |
| --- | --- |
| Duration and volume | Sender exited successfully after 930.42 seconds with 98 acknowledgements. The CSV contains exactly 98 rows spanning 929.798 seconds. |
| Loopback scope | Windows reported the listener bound to `127.0.0.1:8765`. Every CSV row records `127.0.0.1` and a UTC timestamp. |
| Live verdict | `DETECTED` across 97 gaps. Mean 9.59 seconds, relative standard deviation 30.86%, cutoff 40%. |
| Synthetic control | Matched 10-second mean gap with different timing. Regular source detected and bursty source missed. |
| Detector tests | All four unittest cases passed, covering the control, insufficient and zero-span series, a header-only CSV, and a malformed timestamp. |
| HTTP smoke test | Valid check-in returned an empty 204 and added exactly one CSV row. Wrong path returned 404. Invalid content type, malformed JSON, wrong event, and oversized body returned 400. Existing log stayed intact, and the sender exited with an error when the listener was offline. |
| Module 1 | All four pre-change SHA-256 hashes match. |

The capture ran on Windows 11 with Python 3.12.10. Linux VM replay remains unverified. The evidence consists of the [raw CSV](../../../docs/evidence/beacon_checkins.csv) and [detector output](../../../docs/evidence/beacon_detector_run.log).
