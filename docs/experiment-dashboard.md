# Experiment dashboard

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

1. Open **Settings**, confirm the addresses, interface, port, and installed profile files, then save. Start with checksum correction enabled for your virtual interface. Each trial retains the raw PCAP, corrected copy, command, tool version, and hashes. Both defensive engines keep their checksum validation enabled.
2. In **Overview**, select **Network tool readiness**, create the run, and start it. Open its `readiness.json`, effective Suricata configuration, Zeek inventory and loaded scripts, and the separate positive-control logs. The benign listener and capture checks have their own states.
3. Select **Two-VM benign network run**, create it, start it, and click **Continue stage** at each prompt. **Stop selected run** interrupts the runner. **Module 2** shows the selected run's actual observations and verdicts. The Overview lists its raw evidence and diagnostics.
4. Select **Archived network validation** to present the archived positive beacon case. Select **Archived kernel evidence and reports** for the archived rootkit replay. Live benign outcomes use the current run's evidence. Archived observations remain labelled as such.
5. Open **Reports** and generate the four Word reports for a selected completed evidence run. Download from that run's report list. Use **Run history** to review previous runs. The browser only exposes files inside the selected experiment directory.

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

On the actual VMs, confirm source and interface binding, the persistent listener transfer hash, per-workload 13/13 reconciliation, checksum-only derivation when used, and full HTTP visibility in each engine. Confirm the positive-control alert and notice separately. Verify live stop and cleanup through both the capture helper and the optional kernel collector. Record actual applicability and findings for the installed profiles before claiming detection coverage.

The manual two-VM procedure and terminal observer remain available. [Manual two-VM guide](two-vm-setup.md)
