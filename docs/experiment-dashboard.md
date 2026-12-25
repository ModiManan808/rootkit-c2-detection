# Experiment dashboard

[Final Ubuntu–Kali acceptance and presentation guide](final-lab-acceptance.md)

The dashboard evaluates existing defensive controls against labelled evidence. The previous Ubuntu–Kali run confirmed 13/13 HTTP acknowledgements and matching Kali CSV and Ubuntu PCAP requests. Captured checksum errors blocked evidence validation, so that run established communication and collection counts. Detection validation remains pending.

## Start the lab

Use the repository root on both VMs. Confirm the host-only addresses and interface with `ip -br -4 address` and `ip -4 route get 192.168.206.129 from 192.168.206.130` on Ubuntu. Confirm the clocks agree within five seconds with `date -u` on each VM.

On Kali, start the persistent benign service in a regular terminal. One service handles both workloads and preserves a separate CSV for each experiment and workload.

```sh
python3 module2-c2-beacon/listener.py runs/kali-evidence --persistent \
  --bind 192.168.206.129 --allow-source 192.168.206.130 \
  --subnet 192.168.206.0/24 --port 8765
```

On Ubuntu, prepare the project's virtual environment and the capture-only helper once. Enable capture for members of the Wireshark group when the package asks, then sign out and back in after adding your account. Use the actual host-only interface in the verification command. The dashboard uses a bounded capture of the selected pair and port through `dumpcap`. That system executable is the only privileged program in the browser's network collection path. [Dumpcap options](https://www.wireshark.org/docs/man-pages/dumpcap.html)

```sh
sudo apt install python3-venv wireshark-common tcpreplay
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark "$USER"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
# After signing out and back in.
dumpcap -L -i ens33
suricata -V
/opt/zeek/bin/zeek --version
tcprewrite --version
```

Start Ubuntu's dashboard from a regular terminal and open `http://127.0.0.1:8000` in the Ubuntu browser.

```sh
PATH="/opt/zeek/bin:$PATH" .venv/bin/python demo/dashboard.py runs/dashboard --manage
```

1. Open **Lab Tools → Settings**, confirm the addresses, interface, port, and installed profile files, then save. Start with checksum correction enabled for your virtual interface. When correction is needed, the trial retains the raw PCAP, corrected copy, command, tool version, and hashes. Both defensive engines keep their checksum validation enabled.
2. In **Lab Tools → Readiness and technical run controls**, select **Network tool readiness**, create the run, and start it. Open its `readiness.json`, effective Suricata configuration, Zeek inventory and loaded scripts, and the separate positive-control logs. The benign listener and capture checks have their own states.
3. In **Network**, choose **Two-host benign observation** and click **Start**. Use **Continue** at presenter prompts and **Stop** to interrupt the runner. The panel shows the configured topology and actual acknowledgements. It fills the CSV and PCAP counts as that workload's evidence arrives. Open each defensive tool card or **Supporting evidence** for the recorded details.
4. Choose **Archived positive beacon** in Network to replay the saved capture. In **Kernel**, choose a technique and evidence source. Compare both recorded views on one screen. For a sensor trial select **Live benign observation → Start observation**. [Module 1 validation and evidence import](module1-live-validation.md)
5. Open **Reports** to review archived findings and the selected run. Generate the four Word reports for a completed evidence run and download them from its report list. **Lab Tools → Run history** reopens past evidence. **Run artifacts** lists files inside the selected experiment directory.

The readiness run replays the archived benign fixture under the existing Suricata rules and standalone Zeek policy. It preserves effective configuration, tool versions, rule hashes, and visibility and shutdown results. A separate Suricata rule and Zeek notice script intentionally identify the fixed lab HTTP request to verify each reporting channel. These readiness signals carry no detection credit in research experiments. Applicability in the real run still depends on a reviewed profile matching the installed configuration and the experiment endpoints. [Suricata command-line options](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html) · [Zeek loaded-script inventory](https://docs.zeek.org/en/v8.0.12/scripts/policy/misc/loaded-scripts.zeek.html)

## Optional Ubuntu kernel collector

**Kernel tool readiness** and **Benign kernel observation** invoke the existing defensive runners. Ordinary accounts can review archived evidence and receive diagnostic results. To allow live kernel collection through the browser, an administrator must first install a reviewed copy of the defensive collector under a root-owned, non-user-writable directory. The optional helper accepts only preflight or fixed benign observation and three fixed Tracee selections. It writes evidence to a root-owned temporary directory and transfers the bounded archive to the browsing account. Kernel specimens are exercised only outside this workflow.

For example, from a reviewed project checkout on Ubuntu:

```sh
sudo install -d -m 0755 /opt/detection-lab
tar --exclude='__pycache__' --exclude='*.pyc' -cf - demo detection ebpf run_pipeline.py |
  sudo tar --no-same-owner --no-same-permissions -xf - -C /opt/detection-lab
sudo chmod -R go-w /opt/detection-lab
sudo visudo -f /etc/sudoers.d/detection-lab
```

In that file, replace `YOUR_UBUNTU_USER` with the Ubuntu dashboard account. Grant only the exact commands needed.

```sudoers
Cmnd_Alias DETECTION_LAB = /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect preflight none, /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect preflight out-of-box, /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect preflight tuned, /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect observe none, /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect observe out-of-box, /usr/bin/python3 -I /opt/detection-lab/demo/kernel_bridge.py collect observe tuned
YOUR_UBUNTU_USER ALL=(root) NOPASSWD: DETECTION_LAB
```

Then start the dashboard with the installed helper path. Keep the root-owned copy synchronized through administrator review when updating the project. BCC compilation compatibility and Tracee version or CLI errors remain visible in the selected kernel run. [Ubuntu kernel and Tracee prerequisites](ubuntu-validation.md)

```sh
PATH="/opt/zeek/bin:$PATH" .venv/bin/python demo/dashboard.py runs/dashboard --manage \
  --kernel-helper /opt/detection-lab/demo/kernel_bridge.py
```

## Remaining acceptance run

Phase 3.2 passed 102 Windows regression tests. Playwright exercised the archived walkthroughs, guided stage continuation, cancellation, a missing-profile failure, history selection, evidence expansion and report download. On Windows loopback, both fresh benign workloads matched 13 HTTP acknowledgements, 13 listener CSV rows and 13 captured requests each. Suricata and Zeek were unavailable in that environment. The local review screenshots are in `runs/phase32-review/`.

On the actual VMs, confirm source and interface binding, the persistent listener transfer hash, per-workload 13/13 reconciliation, checksum-only derivation when used, and full HTTP visibility in each engine. Confirm the positive-control alert and notice separately. Verify live stop and cleanup through both the capture helper and the optional kernel collector. Record actual applicability and findings for the installed profiles before claiming detection coverage.

The manual two-VM procedure and terminal observer remain available. [Manual two-VM guide](two-vm-setup.md)

[Stabilization findings and exact Ubuntu–Kali acceptance steps](milestone-3-acceptance.md)

## Phase B presentation checks

- **Localhost benign observation** starts a local listener on `127.0.0.1:8765`. Kali is unnecessary for this mode. On Ubuntu, verify capture access with `dumpcap -L -i lo` (use `ip -br link` to confirm the loopback interface name). Leave the port free and choose **Start**, then **Continue**. Watch HTTP 204 acknowledgements and their timestamps during capture. The timeline switches to PCAP timestamps after collection. Check that all three counts match for each workload. Use the recording selector to revisit the health checks after the irregular workload.
- **Two-host benign observation** uses the configured IPs, interface and listener port. Start the Kali service and the Ubuntu dashboard using the commands above. Verify the labelled endpoints, actual HTTP acknowledgements, listener transfer and capture reconciliation. If a checksum-corrected copy is used, compare the hashes in **Supporting evidence** with the raw and derived files in **Lab Tools → Run artifacts**.
- **Archived positive beacon** replays the labelled recording and benign control. It shows captured timestamps and saved CSV rows. Live acknowledgement counts are unavailable in this mode. Use the recording selector to compare the two samples.
- In each mode, review the Suricata and Zeek cards for replay execution, HTTP visibility, logged records, policy applicability and verdict. Readiness positive controls remain under **Lab Tools**. Zero alerts and unverified policy applicability leave the research comparison inconclusive.
