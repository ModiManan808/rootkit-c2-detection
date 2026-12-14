# Module 2 mentor walkthrough

## Ubuntu 24.04 setup

On the prepared VM, keep Suricata 8.0.3, Zeek 8.0.12 and the existing Emerging Threats Open rules snapshot. Install the remaining dependencies and check the versions. On a fresh 24.04 installation, provision Suricata and Zeek using their package instructions first. Ubuntu's default repositories may offer different versions from those used in the diagnostic. [Suricata packages](https://docs.suricata.io/en/suricata-8.0.3/install.html) · [Zeek packages](https://docs.zeek.org/en/v8.0.12/install.html#binary-packages)

```sh
sudo apt update
sudo apt install python3-venv tcpreplay
export PATH="/opt/zeek/bin:$PATH"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
suricata -V
zeek --version
tcprewrite --version
sudo test -r /etc/suricata/suricata.yaml
sudo test -s /var/lib/suricata/rules/suricata.rules
```

Run from the project root on the isolated VM. Archived mode runs as your normal user. Live mode needs packet capture permissions. Use a fresh output directory for each run.

```sh
.venv/bin/python demo/run_module2_demo.py runs/mentor-archive --mode archived --suricata-timeout 300
sudo env PATH=/opt/zeek/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
  "$PWD/.venv/bin/python" demo/run_module2_demo.py runs/mentor-live --mode live \
  --normalize-checksums --suricata-timeout 300
```

Add `--no-pause` for rehearsal without prompts or `--reports` for Word documents. The demo pauses after each of the first nine stages. Suricata gets 300 seconds per offline replay by default. Use `--suricata-config PATH` and `--suricata-rules PATH` if your config or rules bundle is elsewhere. Check that custom file outputs use relative names so they resolve inside the run's log directory. [Suricata log directory option](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html)

The demo lists available tools before step 1. Missing engines yield `NOT RUN`. Failed or incomplete recognition of the input yields `INCONCLUSIVE`. Each live workload should save 13 listener rows and 13 distinct requests in the raw PCAP. The collector waits for the sniffer to be ready, then waits up to five seconds for the final captured HTTP 204 exchanges before stopping. Compare the displayed counts for both workloads. A mismatch preserves the available files and skips scoring that sample.

With `--normalize-checksums`, each reconciled benign sample keeps `traffic.pcap` and creates `checksum-corrected.pcap` alongside `normalization.json` and `tcprewrite.log`. The verifier checks the timestamps, link type, packet order, lengths and bytes outside the IPv4/TCP checksum fields. Both engines validate checksums during replay. The timing comparator reads the original. Omit the flag with a fresh run directory to compare raw engine input. Archived recordings always replay as raw copies.

The author's manual Ubuntu diagnostic achieved 13/13 HTTP visibility in both engines on a corrected copy of the irregular recording. Earlier raw trials showed Suricata SID 2200074 and Zeek connection history `C`, with no HTTP records. Compare the live matrix to the acceptance target of 13/13 HTTP visibility for both engines on both fresh benign recordings. The diagnostic alone establishes that result only for the irregular recording tested. [Zeek connection history](https://docs.zeek.org/en/v8.0.12/scripts/base/protocols/conn/main.zeek.html#type-Conn::Info) · [tcprewrite checksum option](https://tcpreplay.appneta.com/tools/tcprewrite/)

The demo reads its raw engine excerpts from `tool-runs/`. The comparison goes in `analysis/network-controls/comparison.json`. With `--reports`, four Word files go in `report/reports/` and retain the historical timing verdict.

### Reviewed detection profiles

Without a review, the demo displays actual visibility and logged alert IDs with detection capability marked unknown. To score attribution for a reviewed profile, pass `--review PATH` before collecting results. Use one JSON entry per reviewed tool under `suricata` or `zeek`.

For ET Open, check the actual loaded rule IDs, network variables such as `HOME_NET` and `EXTERNAL_NET`, direction, HTTP port and any timing or threshold conditions. SID 2200074 is a TCP checksum diagnostic. For standalone Zeek, inspect the actual loaded notice policy and any packages. The standard HTTP and connection logs establish visibility. Score a detection only when a reviewed beacon rule or notice type applies and its output matches the lab transaction. [Suricata rule format](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html) · [Zeek Notice framework](https://docs.zeek.org/en/v8.0.12/frameworks/notice.html)

- Each entry needs `version`, `capability`, `coverage_note`, and `signals` as described in the [offline validation guide](module2-control-validation.md#2-record-scope-and-import-the-tool-output). Use the exact version text printed by the demo preflight. Map actual rule IDs or notice types to `beacon` or `related` before scoring the outputs.
- For Suricata, include `configuration_sha256` and `rules_sha256` of the selected files. For Zeek, include `binary_sha256` of the installed executable. Preflight prints these hashes. A mismatch leaves coverage unverified.

## Talking points

1. **State the question.** “We know the lab produced repeated HTTP check-ins. I want to see what two existing security controls can observe and what they classify as suspicious.”
2. **Show the evidence.** Point to the PCAP and listener CSV for each run. The beacon archive has 19 check-ins and the irregular benign control has 13. Both carry the same HTTP request. The 98-check-in CSV is historical timing evidence.
3. **Show what each tool saw.** In the matrix, point to the HTTP visibility count. Show a Suricata EVE flow or a Zeek connection UID where available. Then point to the separate security-signal column. Follow a credited alert back to its flow or transaction and reviewed rule or notice type.
4. **Read the verdict with its scope.** Explain a miss only if the documented profile covered the traffic and the input was valid. Show any attributed benign beacon classification as a false positive. Point out that the lab timing rule is an additional comparator. Read any unavailable or uncertain result as such.
5. **Close with the limitation.** These are short localhost trials with one benign control. RITA needs eligible evidence. The tables preserve the historical timing result and show external control results separately.

If a tool is unavailable, use the same demo command and show its recorded `NOT RUN` row. That preserves the distinction between an unrun experiment and a completed trial that missed the behavior.

## Manual live walkthrough

1. **Start with the periodic health checks.** The capture command starts a listener on localhost, prints each accepted request and its CSV timestamp, saves evidence, and stops the listener. Show that a timing alert on this workload would be a benign false positive.

   ```sh
   sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/manual-health --health-checks --show-requests
   ```

2. **Repeat with the irregular control.** Show the spacing change in the terminal and compare the two CSVs and PCAPs.

   ```sh
   sudo "$PWD/.venv/bin/python" module2-c2-beacon/capture_run.py runs/manual-irregular --benign --show-requests
   ```

3. **Replay each capture and inspect raw records.** The example creates separate checksum-corrected copies and prints hashes. Use the integrated demo to verify provenance and score the trial. These shell commands use the existing local config and rules. The offline child skips its optional Hyperscan cache and Unix command socket to avoid shared permissions and conflicts with a running service. No service control is needed. [Hyperscan cache](https://docs.suricata.io/en/suricata-8.0.3/performance/hyperscan.html#hyperscan-caching) · [Unix command socket](https://docs.suricata.io/en/suricata-8.0.3/unix-socket.html)

   ```sh
   for sample in health irregular; do
     raw="$PWD/runs/manual-$sample/traffic.pcap"
     work="$PWD/runs/manual-tools-$sample"
     mkdir "$work" && mkdir "$work/suricata" "$work/zeek" || break
     pcap="$work/checksum-corrected.pcap"
     sudo tcprewrite --fixcsum --infile="$raw" --outfile="$pcap" || break
     sudo sha256sum "$raw" "$pcap" | tee "$work/sha256.txt"
     timeout 300s suricata -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/suricata.rules \
       -r "$pcap" -l "$work/suricata" -k all --init-errors-fatal \
       --set pcap-file.delete-when-done=false --set unix-command.enabled=no --set detect.sgh-mpm-caching=no \
       >"$work/suricata/engine.log" 2>&1
     printf 'Suricata exit: %s\n' "$?"
     (cd "$work/zeek" && zeek -r "$pcap" LogAscii::use_json=T >engine.log 2>&1)
     printf 'Zeek exit: %s\n' "$?"
     for log in "$work/suricata/eve.json" "$work/zeek/conn.log" "$work/zeek/http.log" "$work/zeek/notice.log"; do
       if [ -s "$log" ]; then head -n 2 "$log"; else printf 'No records available in %s\n' "$log"; fi
     done
   done
   ```

4. **Show the existing timing comparator.** Interpret each verdict against the known benign label. Then use the interactive demo for the validated comparison matrix. [Manual trial import format](module2-control-validation.md#2-record-scope-and-import-the-tool-output)

   ```sh
   .venv/bin/python -m detection.beacon_detector runs/manual-health/traffic.pcap
   .venv/bin/python -m detection.beacon_detector runs/manual-irregular/traffic.pcap
   ```
