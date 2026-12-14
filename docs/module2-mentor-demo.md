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

### Ubuntu result at commit `6f95f35`

The author reported the following completed benign runs on Ubuntu with Suricata 8.0.3 and Zeek 8.0.12. Both listener/PCAP checks agreed at 13/13, and evidence validation passed for all four external replays.

| Live benign workload | Tool | Execution | HTTP visibility | Security records observed | Detection verdict |
|---|---|---|---|---|---|
| Periodic health checks | Suricata | Complete, exit 0 | 13/13 | 0 alerts | INCONCLUSIVE |
| Periodic health checks | Zeek | Complete, exit 0 | 13/13 | 0 notices | INCONCLUSIVE |
| Irregular HTTP | Suricata | Complete, exit 0 | 13/13 | 0 alerts | INCONCLUSIVE |
| Irregular HTTP | Zeek | Complete, exit 0 | 13/13 | 0 notices | INCONCLUSIVE |

The comparison verified that both tools saw all captured HTTP requests. The zero counts describe alerts and notices written during these replays. No reviewed profile was supplied, so beacon coverage remains unverified. The timing comparator flagged the periodic benign workload, a false positive, and returned an expected negative on irregular benign HTTP.

Present the archived labeled beacon evaluation separately, using its original captures and historical timing verdict. It supplies a positive-case evaluation. The live workloads are both benign and address visibility and observed behavior on negative examples. A positive-case miss requires eligible positive traffic, verified visibility and attribution prerequisites, an applicable detection profile, and no credited detection.

The demo reads its raw engine excerpts from `tool-runs/`. The comparison goes in `analysis/network-controls/comparison.json`. With `--reports`, four Word files go in `report/reports/` and retain the historical timing verdict.

### Reviewed detection profiles

Without a review, the demo displays actual visibility and logged alert IDs with detection capability marked unknown. To score attribution for a reviewed profile, pass `--review PATH` before collecting results. Use one JSON entry per reviewed tool under `suricata` or `zeek`.

For ET Open, check the actual loaded rule IDs, network variables such as `HOME_NET` and `EXTERNAL_NET`, direction, HTTP port and any timing or threshold conditions. SID 2200074 is a TCP checksum diagnostic. For standalone Zeek, inspect the actual loaded notice policy and any packages. The standard HTTP and connection logs establish visibility. Score a detection only when a reviewed beacon rule or notice type applies and its output matches the lab transaction. [Suricata rule format](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html) · [Zeek Notice framework](https://docs.zeek.org/en/v8.0.12/frameworks/notice.html)

- Each entry needs `version`, `capability`, `coverage_note`, and `signals` as described in the [offline validation guide](module2-control-validation.md#2-record-scope-and-import-the-tool-output). Use the exact version text printed by the demo preflight. Map actual rule IDs or notice types to `beacon` or `related` before scoring the outputs.
- Suricata preflight checks the top-level YAML and explicit rules-file hashes. Retain the effective configuration and every referenced local include, threshold, dataset or list that affects a candidate rule. Retain the ET Open revision or snapshot hash, engine build and startup diagnostics.
- Zeek preflight checks `binary_sha256`. That identifies the executable. Loaded script and plugin identity requires separate evidence. Collect the exact command, working directory and script/plugin search paths, the resolved scripts and their hashes, loaded plugins and package versions, and applicable notice predicates, filters or suppression settings. Recheck those inputs for every review reuse.
- Keep capability `unknown` when the Ubuntu evidence cannot support a scope claim. Record the exact rule ID and revision or notice type and its predicates before assigning a signal mapping. [ET Open publisher FAQ](https://community.emergingthreats.net/t/frequently-asked-questions/56) and [Suricata rule management](https://docs.suricata.io/en/suricata-8.0.3/rule-management/suricata-update.html) describe available rules. [Zeek standalone replay](https://docs.zeek.org/en/v8.0.8/quickstart.html#running-zeek) and the [Notice framework](https://docs.zeek.org/en/v8.0.8/frameworks/notice.html) describe observation and notice policy. Ubuntu's actual loaded inputs establish this experiment's scope.

### Ubuntu verification

Run this from the project root with the prepared VM and pinned tools. Use a fresh output directory.

```sh
export PATH="/opt/zeek/bin:$PATH"
.venv/bin/python -m unittest discover -s tests -p 'test_module2*.py'
.venv/bin/python -m unittest discover -s tests -p 'test_network_controls.py'
mkdir -p runs
run="$(mktemp -d "$PWD/runs/mentor-review-live.XXXXXX")"
sudo env "PATH=$PATH" "$PWD/.venv/bin/python" demo/run_module2_demo.py "$run" \
  --mode live --normalize-checksums --suricata-timeout 300 --no-pause --reports
.venv/bin/python - "$run" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
rows = json.loads((root / "analysis/network-controls/comparison.json").read_text())
tools = [row for row in rows if row["source"] in {"suricata", "zeek"}]
assert {(row["source"], row["raw_output"]["sample"]) for row in tools} == {
    (tool, sample) for tool in ("suricata", "zeek")
    for sample in ("health-checks", "irregular-http")
}
assert len(tools) == 4
for row in tools:
    facts = row["raw_output"]
    assert row["evidence_origin"] == "live" and facts["label"] == "benign"
    assert facts["collection"] == "complete" and facts["exit_code"] == 0
    assert facts["collection_valid"] and facts["expected_http"] == facts["visible_http"] == 13
    print(row["source"], facts["sample"], "exit=0", "HTTP=13/13",
          f"logged={facts['raw_alerts']}", f"capability={facts['capability']}", row["status"])
PY
```

Compare the printed security counts with the saved logs, and report any new observation as observed. A later run may differ from the 13/13 baseline. No `--review` is used here. The standalone `run_pipeline.py analyze` command can return code 1 for a finalized inconclusive comparison. This is the analysis exit status. The per-tool exit codes and evidence checks remain in the comparison.

To regenerate the archived report separately, reuse the saved positive capture in archived mode:

```sh
archive="$(mktemp -d "$PWD/runs/mentor-review-archive.XXXXXX")"
.venv/bin/python demo/run_module2_demo.py "$archive" --mode archived --no-pause --reports
```

For a profile review, collect these files on Ubuntu alongside the run. The Suricata commands read the copied config and rules used for replay in the original trial directory. Copy or hash any resolved includes and auxiliary rule inputs before asserting scope. Check startup diagnostics for the loaded rule count and failures.

```sh
profile="$(mktemp -d "$PWD/runs/mentor-profile.XXXXXX")"
sur_trial="$run/tool-runs/suricata-irregular-http"
zeek_trial="$run/tool-runs/zeek-irregular-http"
sudo env "PATH=$PATH" suricata --build-info > "$profile/suricata-build.txt"
sudo env "PATH=$PATH" sh -c 'cd "$1" && sha256sum configuration.yaml rules.rules &&
  suricata -c configuration.yaml -S rules.rules -k all --init-errors-fatal \
  --set pcap-file.delete-when-done=false --set unix-command.enabled=no \
  --set detect.sgh-mpm-caching=no --dump-config' sh "$sur_trial" \
  > "$profile/suricata-config.txt" 2> "$profile/suricata-config.stderr"
sudo env "PATH=$PATH" zeek --version > "$profile/zeek-version.txt" 2>&1
sudo env "PATH=$PATH" zeek -N > "$profile/zeek-plugins.txt" 2>&1
sudo env "PATH=$PATH" sh -c 'printf "ZEEKPATH=%s\nZEEK_PLUGIN_PATH=%s\n"   "${ZEEKPATH-}" "${ZEEK_PLUGIN_PATH-}"; sha256sum "$(readlink -f "$(command -v zeek)")"' \
  > "$profile/zeek-environment.txt"
# Optional separate provenance replay. Requires strace on the prepared VM.
sudo env "PATH=$PATH" sh -c 'cd "$1" &&
  strace -f -yy -s 4096 -e trace=open,openat,openat2 -o "$2/zeek-open.txt" \
  zeek -r "$3/capture.pcap" LogAscii::use_json=T > "$2/zeek-replay.txt" 2>&1' \
  sh "$profile" "$profile" "$zeek_trial"
```

Run the provenance replay from the separate directory so the scored logs stay intact. Identify successful opens of Zeek scripts, signatures, plugins and policy data in the trace. If relative script loads occur, verify them in the original working-directory context before reusing a review. Hash the resolved inputs and retain the applicable rule or notice conditions. The [Zeek loaded-scripts diagnostic](https://docs.zeek.org/en/v8.0.4/scripts/policy/misc/loaded-scripts.zeek.html) is another way to inventory scripts in a dedicated provenance run. An inventory describes that observed run and cannot recover a past policy if any files have changed.

## Talking points

1. **State the question.** “We know the lab produced repeated HTTP check-ins. I want to see what two existing security controls can observe and what they classify as suspicious.”
2. **Show the evidence.** Point to the PCAP and listener CSV for each run. The beacon archive has 19 check-ins and the irregular benign control has 13. Both carry the same HTTP request. The 98-check-in CSV is historical timing evidence.
3. **Show what each tool saw.** In the matrix, point to the HTTP visibility count. Show a Suricata EVE flow or a Zeek connection UID where available. Then point to the separate security-signal column. Follow a credited alert back to its flow or transaction and reviewed rule or notice type.
4. **Read the verdict with its scope.** Explain a miss only if the documented profile covered the traffic and the input was valid. Show any attributed benign beacon classification as a false positive. Point out that the lab timing rule is an additional comparator. Read any unavailable or uncertain result as such.
5. **Close with the limitation.** These are short localhost trials. The live demonstration has two benign workloads. RITA needs eligible evidence. The tables preserve the historical timing result and show external control results separately.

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
