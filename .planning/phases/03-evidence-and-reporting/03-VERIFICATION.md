---
phase: 03-evidence-and-reporting
status: partial
verified: 2026-12-11
---

# Verification

| Check | Result |
| --- | --- |
| A. Live beacon capture | Pass on Windows with Python 3.12.10 and Npcap. CSV and PCAP each counted 19 requests and returned `DETECTED`. PCAP relative standard deviation was 23.20%. |
| A. Irregular benign control | Pass on the same host. CSV and PCAP each counted 13 accepted local requests and returned `MISSED`. PCAP relative standard deviation was 103.28%. |
| A. Ubuntu VM | Pending fresh Ubuntu replay. The setup guide includes dependency installation, capture permissions, and reproduction commands. |
| B. Reports | All four Word documents reopened. Process hiding was `PARTIAL`, module self-hiding was `MISSED`, and HTTP beaconing was `DETECTED`. The tests also rejected mismatched evidence. |
| C. Archived replay | Pass. Both archived traffic verdicts reproduced and all four reports were generated. |
| C. Live capture and reports | Pass on Windows. Matched CSV and PCAP counts of 17 beacon and 13 benign requests. The module reports used archived evidence. |
| Regression tests | All ten passed. The four Module 1 source file hashes matched. |

The 40% cutoff remains unchanged. Periodic benign traffic can still be flagged.
