# Progress Log

## 2026-12-10 — Module 2 C2 Beaconing

- Added the loopback HTTP check-in agent, CSV listener, and timing detector using the Python standard library.
- Recorded 98 acknowledged check-ins in 15½ minutes on Windows loopback. The detector returned `DETECTED` with a 9.59-second mean gap and 30.86% relative standard deviation against a 40% cutoff. [Raw check-ins](evidence/beacon_checkins.csv) · [Detector output](evidence/beacon_detector_run.log)
- The detector returned `MISSED` for a synthetic bursty control with the same mean gap as the regular test series. Linux VM replay remains unverified.

## 2026-12-11 — Packet capture, gap reports, and pipeline

- Extended the detector to read real loopback PCAPs. On Windows, both evidence formats counted 19 beacon requests and returned `DETECTED`. Both counted 13 irregular benign requests and returned `MISSED`. [Beacon verdicts](evidence/beacon_pcap_detector.log) · [Benign verdicts](evidence/benign_http_detector.log)
- Generated three evidence-based Word reports and a combined summary. Process hiding was `PARTIAL`, module self-hiding was `MISSED`, and HTTP beaconing was `DETECTED`. [Combined summary](reports/summary.docx)
- Verified the single-command archived replay and a separate live Windows capture of 17 beacon requests and 13 benign requests. Both generated all four reports. All ten tests passed. Fresh Ubuntu VM verification remains pending. [Ubuntu setup](ubuntu-setup.md)
