# Milestone 3 stabilization and acceptance

## What the first acceptance run established

Ubuntu and Kali produced 13 matching requests in each live benign workload. Suricata and Zeek each logged 13 security records under their separate harmless positive-control profiles. The earlier live comparison stopped at PCAP integrity validation. The corrected build retains the raw PCAP and reconstructs the derivative with the original file header, snap length, encapsulation and packet record headers. It independently verifies IPv4 and TCP checksums and rejects non-checksum byte changes.

### Research profile observations

| Archived input | Suricata 8.0.3 with ET Open | Zeek 8.0.12 standalone |
| --- | --- | --- |
| Labelled beacon | 19/19 HTTP, zero alerts | 19/19 HTTP, zero notices |
| Irregular benign control | 12/13 HTTP | 13/13 HTTP |

The author observed complete execution in the above comparisons. Detection-profile applicability remains unverified and the external detection verdicts remain inconclusive. Suricata logs alerts for applicable signature matches subject to its active configuration. Review the recorded rules, variables, destination and port conditions, thresholds and suppressions before claiming coverage. Zeek parses and logs HTTP transactions. Its notices depend on scripts and policy. The standalone policy has no documented applicable cadence detector for the fixed loopback check-in in the evidence supplied. Keep coverage unknown until the actual rules or script and its conditions are verified. Existing positive-control signatures measure the output pipeline separately. [Suricata rule processing](https://docs.suricata.io/en/suricata-8.0.3/rules/rules-internals.html) · [Suricata thresholds and suppression](https://docs.suricata.io/en/suricata-8.0.3/configuration/global-thresholds.html) · [Zeek notices](https://docs.zeek.org/en/v8.0.12/logs/weird-and-notice.html)

Local packet inspection found all 13 requests and their HTTP 204 responses, with valid TCP checksums on the request flows. Twelve connections include their closing TCP exchange. The final connection, client port `45081`, stops after the response without the final acknowledgement or closing exchange. This is a plausible fixture boundary for incomplete visibility. Identifying the missing Suricata transaction requires joining the VM's actual EVE output to the PCAP by source port and flow. For the archived benign trial, list the observed source ports and inspect that final connection.

```sh
jq -r 'select(.event_type == "http") | [.flow_id, .src_port, .dest_port, .http.url] | @tsv' /path/to/eve.json
# If Tshark is already available, inspect the final archived connection.
tshark -r docs/evidence/benign_http_run.pcap -Y 'tcp.port == 45081'
```

Retain the 12/13 result and the original archive. If the readiness fixture continues to show incomplete HTTP visibility, keep that readiness check inconclusive. Assess a future independent benign fixture with 13 verified requests and complete closing exchanges in a separate labelled trial. Record its digest and compare both engines before considering it suitable as a readiness fixture.

## Corrected two-VM acceptance

Use the capture permissions and installed tool configuration in the [mentor workflow](experiment-dashboard.md). On Kali, start the persistent listener using the host-only address and approved Ubuntu source.

```sh
python3 module2-c2-beacon/listener.py runs/kali-evidence --persistent \
  --bind 192.168.206.129 --allow-source 192.168.206.130 \
  --subnet 192.168.206.0/24 --port 8765
```

On Ubuntu, use a regular account, verify the route and clock, then start a fresh dashboard workspace. Confirm both VM clocks with `date -u`.

```sh
ip -4 route get 192.168.206.129 from 192.168.206.130
date -u
dumpcap -L -i ens33
tcprewrite --version
suricata -V
/opt/zeek/bin/zeek --version
PATH="/opt/zeek/bin:$PATH" .venv/bin/python demo/dashboard.py runs/m3-stabilization --manage
```

1. Open `http://127.0.0.1:8000` and confirm **Lab Tools → Settings** uses source `192.168.206.130`, endpoint `192.168.206.129`, interface `ens33`, port `8765` and checksum correction enabled.
2. In **Lab Tools → Readiness and technical run controls**, run **Network tool readiness**. Check its execution and each prerequisite status, archived HTTP visibility, and the separate harmless control outputs.
3. In **Network → Live benign lab**, select **Start** and use **Continue** at each pause. Verify acknowledgment, listener and capture counts for both workloads. The standard run targets 13 requests per workload. Inspect `listener-transfer.json`, `normalization.json`, and both PCAPs. If a derived capture was needed, check it independently from the repository root before evaluating the engine comparison.

```sh
CAP=/path/to/selected/run/output/captures/health-checks
.venv/bin/python -c 'from pathlib import Path; import sys; from detection.capture_provenance import read_checksum_provenance; p=Path(sys.argv[1]); print(read_checksum_provenance(p/"traffic.pcap", p/"checksum-corrected.pcap", p/"normalization.json")["envelope"])' "$CAP"
```

Repeat for `irregular-http`. Expect `original-classic-pcap-headers` on each checked derivative. Review actual HTTP visibility, attributed records and applicability. A benign sample should never be counted as a positive beacon trial. Use **Network → Archived positive beacon** for the labelled recording. Inspect the 19 expected requests and each tool's actual visibility. Treat unknown coverage as inconclusive even if every request was visible.

For each selected evidence run, open **Reports** and choose **Generate selected run’s reports**. Download `rootkit_process_hiding.docx`, `rootkit_module_hiding.docx`, `http_beaconing.docx` and `summary.docx`. Match the network report's topology, counts and control matrix to the selected run, and verify its evidence directory, manifest hash, timestamps, tool versions and calibration section. Check that the historical `PARTIAL`, `MISSED` and `DETECTED` verdicts stay separate from selected-run comparisons and that readiness and harmless positive-control observations are evaluated independently. Also confirm that a stopped or blocked run preserves the recorded reason and that a previous run's results do not appear as current results.

## Kernel collector acceptance

The reported VM is Ubuntu 26.04.1 LTS with kernel `7.0.0-48-generic`, Python `3.14.4`, BCC `0.35.0+ds-1ubuntu2` and LLVM/Clang `21.1.8`. The ordinary dashboard account could not establish tracepoint availability. Use the [restricted collector installation](experiment-dashboard.md#optional-ubuntu-kernel-collector) and update the administrator-owned copy to the same reviewed build.

```sh
uname -r
/usr/bin/python3 --version
dpkg-query -W python3-bpfcc libbpfcc
tracee version
PATH="/opt/zeek/bin:$PATH" .venv/bin/python demo/dashboard.py runs/m3-kernel-check --manage \
  --kernel-helper /opt/detection-lab/demo/kernel_bridge.py
```

Run **Kernel tool readiness** and inspect its diagnostic JSON. Missing helper authorization is an execution/access issue. Unreadable tracepoints under the ordinary account stay unverified. Missing tracepoints after authorized collection, missing headers or an unsuccessful system-Python BCC import are prerequisite failures. A successful `tracee version` identifies v0.24.1. Tuned event listing, BTF and kallsyms access, startup, observed benign activity, loss counters and clean shutdown require their own checks.

Run **Benign kernel observation** only through the existing fixed collector. Inspect `lifecycle/status.json`, `lifecycle/monitor.stderr.log` and the journal. The `bcc-initialize` stage covers BCC compilation and initialization. Check compiler diagnostics before naming a compilation failure. The `attach` stage covers hook and buffer setup. Require `trial_ready` plus the valid, loss-free benign observation for a successful trial. The earlier BCC compatibility problem remains unresolved until this stage is exercised on the VM.

Finally, open **Kernel**, select each technique, and use **Start walkthrough** and **Continue** to compare the archived evidence to the corresponding Word report. Use the run history in **Lab Tools** to reselect completed runs and verify the matching evidence and downloads. Shut down the dashboard and the Kali listener once evidence and manifests are saved.
