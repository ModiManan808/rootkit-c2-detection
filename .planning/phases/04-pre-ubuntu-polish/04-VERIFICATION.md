---
phase: 04-pre-ubuntu-polish
status: passed
verified: 2026-12-11
---

# Verification

| Check | Result |
| --- | --- |
| ATT&CK | Current Enterprise sources confirmed Rootkit `T1014` for both hiding behaviors and Web Protocols `T1071.001` for HTTP. All reports carry named citations. |
| Reports | All four Word files reopened. Each listed evidence path exists. The original verdicts and evidence values were preserved. |
| Repository | A temporary Git index verified ignore rules, LF checkout with `core.autocrlf=true`, and byte preservation of binary evidence. CSV records were unchanged after newline normalization. A fresh loopback smoke test wrote LF CSV. |
| Documentation | Local links resolved, CLI flags matched the Python scripts, and all shell examples passed Bash syntax checks. |
| Regression | All ten tests passed. Archived replay generated all four readable reports. The Module 1 source hashes matched. |

Fresh Ubuntu VM verification is pending and will be performed by the author. The Module 1 checklist records evidence acceptance criteria for the author's separate lab run.
