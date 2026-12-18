# Two-VM laboratory and mentor demonstration

Ubuntu sends fixed benign HTTP check-ins and captures packets. Kali accepts those requests and writes the application CSV. The positive beacon example uses the existing labelled archive. Keep both VMs on the same host-only network, `192.168.206.0/24`.

## 1. Identify the host-only interfaces

From Ubuntu, check that the route uses the interface that holds `192.168.206.130/24`. The route should go directly to Kali through that interface.

```sh
ip -br -4 address show
ip -4 route get 192.168.206.129 from 192.168.206.130
```

On Kali, check that the return route uses the interface that holds `192.168.206.129/24`.

```sh
ip -br -4 address show
ip -4 route get 192.168.206.130 from 192.168.206.129
```

Use the interface after `dev` in Ubuntu's route for `--interface`. Check that the VM clocks agree within five seconds with `date -u` on each VM. The collector requires both the expected request count and timestamps that match across the two machines.

## 2. Prepare each VM

Use the repository root on each VM. On Ubuntu, reuse the existing Suricata and Zeek configuration and rules. [Engine setup and profile review](module2-mentor-demo.md)

```sh
sudo apt install python3-venv
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export PATH="/opt/zeek/bin:$PATH"
suricata -V
zeek --version
```

Kali needs Python 3 and the repository files. The listener binds to the Kali host-only IP on port 8765 and accepts HTTP check-ins from the specified Ubuntu IP. Start it only when the Ubuntu terminal prompts for that sample. Run the two listeners one at a time, in fresh directories.

## 3. Open the browser observer on Ubuntu

In a regular Ubuntu terminal, start the observer before the capture. Open `http://127.0.0.1:8000` in the **Ubuntu VM's browser**. The observer reads the run directory while the Python demo continues in the second terminal.

```sh
.venv/bin/python demo/dashboard.py runs/mentor-two-vm
```

## 4. Run the live demonstration on Ubuntu

In the second Ubuntu terminal, replace the interface placeholder with the actual name. Use the same output path as the observer and choose a new path for each rehearsal.

```sh
IFACE='replace-with-ubuntu-host-only-interface'
sudo env PATH="/opt/zeek/bin:$PATH" "$PWD/.venv/bin/python" \
  demo/run_module2_demo.py runs/mentor-two-vm --mode distributed \
  --source 192.168.206.130 --endpoint 192.168.206.129 --interface "$IFACE" \
  --observe --reports --suricata-timeout 300
```

At the health-check prompt, run the first command on Kali and wait for `Listening on 192.168.206.129:8765`. Press Enter in Ubuntu. When Ubuntu says to transfer the CSV, stop the Kali listener with Ctrl+C, transfer the file, then press Enter in Ubuntu again. Repeat at the irregular workload prompt with the second listener.

```sh
mkdir -p runs/mentor-kali
python3 module2-c2-beacon/listener.py runs/mentor-kali/health-checks.csv \
  --bind 192.168.206.129 --allow-source 192.168.206.130
# Run the next command only when Ubuntu is ready for the irregular workload.
python3 module2-c2-beacon/listener.py runs/mentor-kali/irregular-http.csv \
  --bind 192.168.206.129 --allow-source 192.168.206.130
```

Transfer each stopped listener's CSV through a VM shared folder or existing SSH access. For example, if Kali already runs SSH and has a user named `kali`, pull each file from Ubuntu, then copy it into the exact path printed by the demo. Replace the remote absolute path with the path shown by `realpath` on Kali.

```sh
scp kali@192.168.206.129:/absolute/project/runs/mentor-kali/health-checks.csv "$HOME/mentor-health.csv"
sudo install -m 0644 "$HOME/mentor-health.csv" runs/mentor-two-vm/captures/health-checks/checkins.csv

scp kali@192.168.206.129:/absolute/project/runs/mentor-kali/irregular-http.csv "$HOME/mentor-irregular.csv"
sudo install -m 0644 "$HOME/mentor-irregular.csv" runs/mentor-two-vm/captures/irregular-http/checkins.csv
```

While the workloads run, the Network tab shows the actual client responses. After each transfer it shows the listener and PCAP counts, then the Suricata and Zeek observations. The terminal pauses between stages. Switch to Module 1 to show the archived rootkit evidence and Module 3 to open the generated reports. Stop the observer with Ctrl+C when finished.

### Evidence and acceptance

- Each benign workload should produce 13 accepted requests in the Kali CSV and 13 distinct requests in the raw Ubuntu PCAP. Ubuntu waits for the captured HTTP 204 responses before closing the capture. A missing file, checksum error, or count or time mismatch yields inconclusive evidence.
- Raw PCAPs and transferred CSVs are stored under `captures/`. Tool trial records identify the endpoints and capture interface and hash the input files. If checksum offloading affects the raw capture, use a **fresh** run directory, install `tcpreplay` on Ubuntu, and add `--normalize-checksums`. The demo retains the originals and verifies the timestamp and packet-byte equivalence of the derivative outside the checksum fields. Both engines keep checksum validation enabled.
- Check that each engine sees 13/13 HTTP requests per workload. Record actual alerts and notices separately. A reviewed profile for this topology must include `"endpoints": {"source": "192.168.206.130", "target": "192.168.206.129"}` as well as the existing version and profile hashes. Without matching coverage the detection verdict remains inconclusive even when visibility is complete.
- Check that the Ubuntu capture stops and the Kali listener has been stopped before starting another sample. Keep the raw evidence if any check fails.

## Archived and localhost demonstrations

For the archived positive beacon plus benign control, start the observer with `runs/mentor-archive-web` and run the matching demo in the second terminal. Both commands are unprivileged when the rules and config are readable.

```sh
.venv/bin/python demo/dashboard.py runs/mentor-archive-web
# In a second terminal
.venv/bin/python demo/run_module2_demo.py runs/mentor-archive-web --mode archived --observe --reports
```

For the original localhost benign demo, point the observer at a fresh directory and use that same directory with `--mode live --observe` in the second terminal. Local packet capture still requires privileges. The legacy archived pipeline also supports `run_pipeline.py OUTPUT --replay --demo --observe`.

The real Ubuntu–Kali run, interface selection, clock alignment, and both engines' visibility and policy applicability need verification on the actual VMs.
