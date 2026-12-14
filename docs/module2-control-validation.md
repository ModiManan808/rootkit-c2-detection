# Module 2 offline security-control validation

The study asks whether existing controls see and classify a known laboratory behavior. The listener log and PCAP are independent observations of the requests. Suricata and Zeek supply the external security decisions. The existing timing rule is an additional research comparator. The archived Module 2 captures cover 19 beacon check-ins over roughly three minutes and 13 irregular benign check-ins over roughly 19 seconds. Both use loopback and the same HTTP request bytes. The 98-check-in CSV has no corresponding PCAP.

The commands below are for offline use on the isolated Ubuntu VM. They preserve the archived captures and use working copies. The adapters have been tested offline with real archived PCAPs and synthetic tool logs. Actual Suricata and Zeek trials on Ubuntu are pending.

## 1. Replay the captures

From the project root, use the existing Python virtual environment. Provision a supported Suricata binary and an existing ruleset, and install Zeek from its official Ubuntu binary packages. Have both binaries on `PATH` before the offline run. Use the same Suricata configuration and rules for both captures. The commands use only Zeek's packaged, standalone profile. [Suricata packages and setup](https://docs.suricata.io/en/suricata-7.0.3/quickstart.html) · [Zeek installation](https://docs.zeek.org/en/current/install.html)

```sh
command -v suricata
command -v zeek
CFG=/etc/suricata/suricata.yaml
RULES=/var/lib/suricata/rules/suricata.rules
work="$PWD/runs/module2-controls"
(
set -e
test -r "$CFG"
test -r "$RULES"
mkdir -p runs
mkdir "$work"
for item in beacon benign; do
  sample=beacon_pcap
  if [ "$item" = benign ]; then sample=benign_http; fi
  for tool in suricata zeek; do
    folder="$work/$tool-$item"
    mkdir "$folder"
    cp "docs/evidence/${sample}_run.pcap" "$folder/capture.pcap"
    cp "docs/evidence/${sample}_checkins.csv" "$folder/checkins.csv"
  done

  cp "$CFG" "$work/suricata-$item/configuration.yaml"
  cp "$RULES" "$work/suricata-$item/rules.rules"
  (
    cd "$work/suricata-$item" || exit
    suricata -V >version.txt
    code=0
    timeout 300s suricata -c configuration.yaml -S rules.rules -r capture.pcap -l "$PWD" \
      -k all --init-errors-fatal --set pcap-file.delete-when-done=false \
      --set unix-command.enabled=no --set detect.sgh-mpm-caching=no >engine.log 2>&1 || code=$?
    printf '%s\n' "$code" >exit.txt
  )
  (
    cd "$work/zeek-$item" || exit
    zeek --version >version.txt 2>&1
    printf '%s\n' 'Packaged standalone scripts; zeek -r capture.pcap LogAscii::use_json=T' >configuration.txt
    sha256sum "$(command -v zeek)" >>configuration.txt
    code=0
    zeek -r capture.pcap LogAscii::use_json=T >engine.log 2>&1 || code=$?
    printf '%s\n' "$code" >exit.txt
    if [ "$code" -eq 0 ] && [ ! -e notice.log ]; then
      : >notice.log
      printf '%s\n' 'Zeek exited 0 without writing a notice log.' >>engine.log
    fi
  )
done
)
```

Use fresh directories. Confirm the Suricata YAML enables EVE alert, HTTP, and flow records, and inspect startup and rule-loading diagnostics. `-S` selects the existing rules snapshot explicitly. Preserve any YAML includes and reference them in the profile review. The offline process skips the optional Hyperscan cache and Unix socket so it can run alongside the service. Suricata checks all checksums with `-k all`. Zeek uses the standalone default validation. An empty notice stream after a successful exit records that Zeek produced no notice log. A missing HTTP or connection log remains an evidence gap. [Suricata offline flags](https://docs.suricata.io/en/suricata-8.0.3/command-line-options.html) · [Suricata Hyperscan cache](https://docs.suricata.io/en/suricata-8.0.3/performance/hyperscan.html#hyperscan-caching) · [Zeek checksum default](https://docs.zeek.org/en/v8.0.12/scripts/base/init-bare.zeek.html#id-ignore_checksums)

## 2. Record scope and import the tool output

Generate trial records from the files actually present. This step records tool versions, exit codes, and hashes. It starts with unknown detection capability so a clean run with no alerts can never silently become a miss.

```sh
.venv/bin/python - "$work" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
for tool, logs in {
    "suricata": {"configuration": "configuration.yaml", "rules": "rules.rules", "eve": "eve.json"},
    "zeek": {"configuration": "configuration.txt", "conn": "conn.log", "http": "http.log", "notice": "notice.log"},
}.items():
    for label in ("beacon", "benign"):
        folder = root / f"{tool}-{label}"
        code = int((folder / "exit.txt").read_text())
        roles = {"capture": "capture.pcap", "listener": "checkins.csv", "diagnostics": "engine.log", **logs}
        files = {}
        for role, name in roles.items():
            path = folder / name
            if path.is_file():
                files[role] = {"file": name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        trial = {
            "schema": 1, "tool": tool, "version": (folder / "version.txt").read_text().strip(),
            "label": label, "origin": "archived", "collection": "complete" if code == 0 else "incomplete",
            "exit_code": code, "capability": "unknown", "coverage_note": "Profile applicability awaits review.",
            "signals": {}, "files": files,
        }
        with (folder / "trial.json").open("x") as stream:
            json.dump(trial, stream, indent=2)
            stream.write("\n")
PY
```

Review the scope against the actual loaded rules or policies and diagnostics before scoring tool output. Record why the profile applies to loopback, this direction, protocol and port. Mark collection `incomplete` if logs or diagnostics show a processing failure. Keep the same classification mapping for the beacon and benign cases under a shared profile.

| Field | Record |
|---|---|
| `capability` | `configured` when the reviewed, loaded profile applies and has a relevant beacon classifier. `not-configured` when known to be outside the profile. `unknown` when applicability is uncertain. |
| `coverage_note` | Record the basis, including the Suricata network scope or the Zeek notice policy, and whether the archived short loopback data exercises the profile. |
| `signals` | Map exact Suricata signature IDs as JSON string keys, or Zeek `note` types, to `beacon` or `related`. Use `beacon` only when the rule or policy classifies the behavior under study. A generic POST warning can support `related` if it is attributable. A configured profile requires a reviewed `beacon` mapping. |
| `collection` | `complete` for a verified offline run, `incomplete` for failed or incomplete evidence, or `not-run` with a reason. |

```sh
.venv/bin/python run_pipeline.py analyze runs/module2-import --origin archived \
  --suricata-trial "$work/suricata-beacon/trial.json" --suricata-trial "$work/suricata-benign/trial.json" \
  --zeek-trial "$work/zeek-beacon/trial.json" --zeek-trial "$work/zeek-benign/trial.json"
.venv/bin/python run_pipeline.py report runs/module2-reports --from-run runs/module2-import
```

Read `runs/module2-import/network-controls/comparison.json` and the tables in `http_beaconing.docx` and `summary.docx`. A finalized inconclusive import can exit 1 and still be reported. The importer snapshots and verifies the declared files, including the listener CSV when supplied. It checks the direction, endpoints and request times for lab HTTP traffic, then joins Suricata flow and transaction IDs or Zeek UIDs. The short-connection timestamp allowance is one second. This is a correlation check for these laboratory captures. It uses the same loopback HTTP capture scope as the existing research comparator.

## 3. Interpret the matrix

Execution, evidence validation, HTTP visibility and observed alerts or notices are recorded independently of the detection verdict. In particular, an exit-zero, evidence-verified row can show full HTTP visibility and zero observed alerts while coverage remains inconclusive. See the [mentor walkthrough](module2-mentor-demo.md#reviewed-detection-profiles) for effective-profile evidence.

- `DETECTED` requires an attributed beacon classification. On the benign control it is explicitly a **false positive**.
- `PARTIAL` means an attributable related security signal. Ordinary connections and HTTP transactions count toward visibility.
- `MISSED` requires complete eligible beacon evidence, full HTTP visibility, and an applicable configured profile with no attributable alert.
- `INCONCLUSIVE` covers incomplete collection, invalid evidence, insufficient visibility, ambiguous alert attribution or unknown capability.
- `NOT APPLICABLE` covers a known scope exclusion or an expected negative on an eligible benign control. `NOT RUN` records an absent or skipped trial.

Report the single beacon and benign windows as lab observations. The matching request content makes the benign control useful for checking signature specificity. Broader false-positive claims require additional independently collected benign evidence under the same profile. RITA stays deferred because this short same-address traffic is unsuitable for its default pair filtering. Tracee and fresh live eBPF validation are separate future work.
