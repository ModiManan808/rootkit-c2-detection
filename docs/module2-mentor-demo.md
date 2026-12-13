# Module 2 mentor walkthrough

## Ubuntu 24.04 setup

Provision these packages before the offline demonstration. If Suricata and Zeek are already installed, use the existing binaries and ruleset and start from the virtual environment setup. The commands use Zeek's 8.0 LTS package line. [Zeek Linux installation](https://docs.zeek.org/en/current/install.html#binary-packages) · [Suricata rules setup](https://docs.suricata.io/en/suricata-7.0.3/quickstart.html)

```sh
sudo apt update
sudo apt install python3-venv suricata curl gnupg
zeek_repo=https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL "$zeek_repo/Release.key" | gpg --dearmor | sudo tee /etc/apt/keyrings/zeek.gpg >/dev/null
sudo chmod a+r /etc/apt/keyrings/zeek.gpg
printf 'deb [signed-by=/etc/apt/keyrings/zeek.gpg] %s/ /\n' "$zeek_repo" | sudo tee /etc/apt/sources.list.d/zeek.list
sudo apt update
sudo apt install zeek-8.0
export PATH="/opt/zeek/bin:$PATH"
sudo systemctl stop suricata
test -s /var/lib/suricata/rules/suricata.rules || sudo suricata-update
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
suricata -V
zeek --version
```

Run from the project root on the isolated VM. The demo runs as your normal user and reads archived files offline. Use a fresh output directory for each run.

```sh
.venv/bin/python demo/run_module2_demo.py runs/mentor-module2
```

Add `--no-pause` for rehearsal without prompts. The demo pauses after each of the first nine stages. Use `--suricata-config PATH` and `--suricata-rules PATH` if your locally prepared EVE configuration or rules bundle is elsewhere.

The demo lists available tools before step 1. Missing tools yield `NOT RUN`; failed or incomplete replay yields `INCONCLUSIVE`. It saves tool logs in `tool-runs/`, the comparison in `analysis/network-controls/comparison.json`, and four Word files in `report/reports/` under the selected directory.

### Reviewed detection profiles

Without a review, the demo displays actual visibility and logged alert IDs with detection capability marked unknown. To score attribution for a reviewed profile, pass `--review PATH` before collecting results. Use one JSON entry per reviewed tool under `suricata` or `zeek`.

- Each entry needs `version`, `capability`, `coverage_note`, and `signals` as described in the [offline validation guide](module2-control-validation.md#2-record-scope-and-import-the-tool-output). Use the exact version text printed by the demo preflight. Map actual rule IDs or notice types to `beacon` or `related` before scoring the outputs.
- For Suricata, include `configuration_sha256` and `rules_sha256` of the selected files. For Zeek, include `binary_sha256` of the installed executable. Preflight prints these hashes. A mismatch leaves coverage unverified.

## Talking points

1. **State the question.** “We know the lab produced repeated HTTP check-ins. I want to see what two existing security controls can observe and what they classify as suspicious.”
2. **Show the evidence.** Point to the PCAP and listener CSV for each run. The beacon archive has 19 check-ins and the irregular benign control has 13. Both carry the same HTTP request. The 98-check-in CSV is historical timing evidence.
3. **Show what each tool saw.** In the matrix, point to the HTTP visibility count. Show a Suricata EVE flow or a Zeek connection UID where available. Then point to the separate security-signal column. Follow a credited alert back to its flow or transaction and reviewed rule or notice type.
4. **Read the verdict with its scope.** Explain a miss only if the documented profile covered the traffic and the input was valid. Show any attributed benign beacon classification as a false positive. Point out that the lab timing rule is an additional comparator. Read any unavailable or uncertain result as such.
5. **Close with the limitation.** These are short localhost trials with one benign control. RITA needs eligible evidence. The tables preserve the historical timing result and show external control results separately.

If a tool is unavailable, use the same demo command and show its recorded `NOT RUN` row. That preserves the distinction between an unrun experiment and a completed trial that missed the behavior.
