# Ubuntu VM setup

Use the [Ubuntu validation guide](ubuntu-validation.md) for the unified defensive workflow. This page documents the legacy lab commands.

Fresh Ubuntu VM verification is pending and will be performed by the author. The archived Module 2 results were captured on Windows loopback.

Use an isolated Ubuntu VM with Python 3.10 or later. The agent and listener use only `127.0.0.1:8765`. After installing dependencies, the tests and captures can run offline.

```sh
sudo apt update
sudo apt install -y python3-venv tcpdump
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

To check eBPF prerequisites and run a managed benign process trial, follow the [lifecycle monitor instructions](lifecycle-cross-view.md#managed-benign-process-trial-on-ubuntu). The archived replay below can run independently of the live monitor.

From the repository root, use new output directories for each run. The capture command starts and stops the listener, writes the listener CSV, and uses Scapy to capture the actual packets on the loopback interface. Run it with elevated capture permissions. The detector can read both results without elevated permissions.

```sh
sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/ubuntu-beacon --duration 180
python -m detection.beacon_detector runs/ubuntu-beacon/checkins.csv
python -m detection.beacon_detector runs/ubuntu-beacon/traffic.pcap
sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/ubuntu-benign --benign
python -m detection.beacon_detector runs/ubuntu-benign/checkins.csv
python -m detection.beacon_detector runs/ubuntu-benign/traffic.pcap
```

Expect `DETECTED` for the beacon and `MISSED` for the 13-request irregular control, with matching counts for the CSV and packet capture in each run. Timing values vary with scheduling. The PCAP reader counts unique lab HTTP request starts and uses capture timestamps. It requires the request line in one TCP segment and does not infer server acceptance. The CSV records accepted check-ins.

The irregular control sends valid local requests in bursts with pauses. A missed verdict on this sample tests one kind of benign traffic. Regular benign polling can still trigger the detector. The cutoff falls back to 40% until a configuration is fitted. [Calibration methodology](calibration-methodology.md)

## Generate the gap reports

Run the one-command pipeline from the repository root. It uses the archived Module 1 transcript and matching eBPF log, records both Module 2 samples, and writes detector logs and four Word documents to a fresh run directory.

```sh
sudo "$PWD/.venv/bin/python" run_pipeline.py runs/ubuntu --duration 180
```

The Word reports are under `runs/ubuntu/reports/`. For the archived Module 1 run, expect process hiding `PARTIAL` and module self-hiding `MISSED`. For a fresh loopback run, the HTTP report carries the verdict computed from that PCAP.

To replay the archived Module 2 captures without elevated capture permissions, or to regenerate only the bundled reports, use fresh output directories:

```sh
python run_pipeline.py runs/replay --replay
python module3-reporting/generate_report.py --output-dir runs/report-replay
```

Use the [Ubuntu test checklist](ubuntu-test-checklist.md) for the expected results and failure signals.
