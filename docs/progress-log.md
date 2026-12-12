# Progress Log

## 2026-12-10 — Module 2 C2 Beaconing

- Added the loopback HTTP check-in agent, CSV listener, and timing detector using the Python standard library.
- Recorded 98 acknowledged check-ins in 15½ minutes on Windows loopback. The detector returned `DETECTED` with a 9.59-second mean gap and 30.86% relative standard deviation against a 40% cutoff. [Raw check-ins](evidence/beacon_checkins.csv) · [Detector output](evidence/beacon_detector_run.log)
- The detector returned `MISSED` for a synthetic bursty control with the same mean gap as the regular test series. Linux VM replay remains unverified.

## 2026-12-11 — Packet capture, gap reports, and pipeline

- Extended the detector to read real loopback PCAPs. On Windows, both evidence formats counted 19 beacon requests and returned `DETECTED`. Both counted 13 irregular benign requests and returned `MISSED`. [Beacon verdicts](evidence/beacon_pcap_detector.log) · [Benign verdicts](evidence/benign_http_detector.log)
- Generated three evidence-based Word reports and a combined summary. Process hiding was `PARTIAL`, module self-hiding was `MISSED`, and HTTP beaconing was `DETECTED`. [Combined summary](reports/summary.docx)
- Verified the single-command archived replay and a separate live Windows capture of 17 beacon requests and 13 benign requests. Both generated all four reports. All ten tests passed. Fresh Ubuntu VM verification remains pending. [Ubuntu setup](ubuntu-setup.md)

## 2026-12-11 — Lifecycle cross-view detection

- Added a persistent module and process lifecycle journal. Synthetic tests exercise benign load/free and fork/exit, generation reuse, successive visibility discrepancies, and lost telemetry. [Lifecycle experiment](lifecycle-cross-view.md)
- Added separate Tracee 0.24.1 out-of-box and tuned comparison rows. The four regenerated archive reports frame their findings as experimental observations and leave both live Tracee trials `NOT RUN`. [Tracee protocol](tracee-comparison.md) · [Combined report](reports/summary.docx)
- Ubuntu attachment, benign grace calibration, and both live specimen trials remain pending.

## 2026-12-12 — Calibration pipeline dry run

- Fitted a provisional beacon cutoff of 67.06% to two archived Windows beacon runs and one archived benign control. TP 2, FP 0, TN 1, FN 0 describe the development fit only. A held-out evaluation and performance claims require new independent runs.
- The archived auditd log lacked stable load/free timing from both inventories. The module fitter rejected it and the monitor retained the 2,000 ms fallback. Test fixtures verified that a fitted grace takes effect.
- All 27 tests passed with the fallback settings and with the archived beacon fit active in a temporary checkout. Real Ubuntu benign-data collection and calibration are pending. [Calibration methodology](calibration-methodology.md)
