# Final Ubuntu–Kali acceptance and presentation guide

Keep the VMs on the isolated host-only network. Kali serves fixed benign HTTP requests. Ubuntu collects observations and runs the unprivileged dashboard. The historical research walkthroughs use saved evidence.

## 1. Verify the network and start Kali

Run from the repository root on Kali. Check that the return route uses the host-only adapter and compare the UTC clock with Ubuntu. Keep the clocks within five seconds.

```sh
ip -br -4 address
ip -4 route get 192.168.206.130 from 192.168.206.129
date -u
python3 module2-c2-beacon/listener.py runs/kali-evidence --persistent \
  --bind 192.168.206.129 --allow-source 192.168.206.130 --subnet 192.168.206.0/24 --port 8765
```

## 2. Prepare Ubuntu

Run from the repository root. Enable capture for the Wireshark group if requested, add your account, then sign out and back in before verifying capture permissions. Use the actual interface printed after `dev` in the route check.

```sh
ip -br -4 address
ip -4 route get 192.168.206.129 from 192.168.206.130
date -u
sudo apt install python3-venv python3-bpfcc "linux-headers-$(uname -r)" \
  wireshark-common tcpreplay auditd chkrootkit rkhunter
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark "$USER"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

After signing back in, check the installed tools and the existing audit policy. The examples use `ens33` for the host-only interface. Use the verified Tracee v0.24.1 binary and your installed Suricata and Zeek profiles.

```sh
export PATH="/opt/zeek/bin:$PATH"
dumpcap -L -i lo
dumpcap -L -i ens33
suricata -V
zeek --version
tcprewrite --version
tracee version
systemctl is-active auditd
sudo auditctl -l
```

For Module 1 live collection, install the reviewed root-owned helper and authorize the exact preflight and observation commands. Add the separate exact `observe-baseline out-of-box` sudoers entry for full scans. The audit query uses the existing `module_load` key. Review any absence of audit matches against the active rule and recorded observation window. [Restricted helper installation](experiment-dashboard.md#optional-ubuntu-kernel-collector) · [Full scan authorization](module1-live-validation.md#phase-a2-full-defensive-baseline-acceptance)

Start the dashboard as your regular Ubuntu user. Open `http://127.0.0.1:8000` in the Ubuntu browser. For archive-only presentation omit the helper option.

```sh
.venv/bin/python demo/dashboard.py runs/final-lab --manage \
  --kernel-helper /opt/detection-lab/demo/kernel_bridge.py
```

## 3. Present and collect evidence

1. **Kernel.** Select **Historical archive**, then review both hiding techniques and the independent observations. Expect the archived process result **PARTIAL** and the module result **MISSED**. In **Lab Tools**, use **Kernel tool readiness** before a separate **Live benign observation**. With Tracee set to **out-of-box**, check the matching benign PID, recorded event, loss counters and shutdown. Open the independent BCC outcome separately. Repeat with **Include full defensive scans** and record each tool’s actual terminal state and duration. Review audit query status, scanner output and the observation window. Run one cancellation check and confirm the managed children exit.
2. **Network.** In **Lab Tools → Settings**, set the verified host-only addresses, interface, port and tool profile paths. Use **Network tool readiness** to check the existing profiles and the separately recorded harmless positive controls. In **Network**, choose **Localhost benign observation** and then **Two-host benign observation** as separate runs. Use **Continue** at each pause. Compare acknowledgements, listener CSV rows and PCAP requests for both workloads. The fixed workloads target 13 each. A mismatch remains inconclusive. If normalization is needed, verify raw and derived hashes and keep both captures. Check tool execution, HTTP visibility, alerts or notices, and the reviewed profile scope separately. In **Archived positive beacon**, inspect the recorded timeline and benign control. The historical timing-comparator verdict is **DETECTED**. External results depend on the reviewed profiles and the actual replay records.
3. **Reports.** Keep the archive visible and choose a finished run in **Evidence run**. Confirm its origin, execution date, environment, source manifest and missing evidence. Generate and download the four Word files and compare their selected-run sections and provenance with that run. The **Archived kernel evidence and reports** run in **Lab Tools** produces an independent archive-only report set. For an externally imported finalized run, use `.venv/bin/python run_pipeline.py report runs/import-report --from-run runs/vm-import`. Compare results across runs by selecting each run in turn.

Dashboard artifacts are under `runs/final-lab/experiments/`. Check kernel evidence under `output/`, network evidence under `output/captures/` and `output/tool-runs/`, and the network analysis manifest under `output/analysis/`. Generated reports are under `report/reports/` or `output/reports/` for archived kernel replay. Use fresh run directories for repeatable terminal verification.

## Pending live checks

Custom BCC compilation failed on the reported Ubuntu kernel `7.0.0-48-generic` despite authorized tracepoint preflight. Tracee benign collection was observed, while signature readiness remains unverified. Full Ubuntu defensive scans and cancellation, Ubuntu localhost managed capture, and the latest Ubuntu–Kali capture, checksum provenance and real Suricata and Zeek replay still require acceptance. A benign sensor or scan trial establishes only the measured benign behavior.
