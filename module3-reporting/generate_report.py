"""Generate the Word gap reports from saved lab evidence."""

import argparse
import re
import sys
from pathlib import Path

from docx import Document

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.adapters.tracee_adapter import comparison_rows
from detection.correlation.lifecycle_evidence import import_journal
from detection.correlation.saved_evidence import beacon_finding, rootkit_findings
from detection.detection_result import EvidenceOrigin, ObservationStatus

EVIDENCE_DIR = Path("docs/evidence")
INVALID_WORD_TEXT = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
METADATA = (
    (
        "rootkit_process_hiding",
        "Rootkit",
        "Stealth (formerly Defense Evasion)",
        "https://attack.mitre.org/techniques/T1014/",
        "Routine process inventories can omit unauthorized workloads, delaying triage and containment.",
        "Forward kernel process start and exit events off host. Match still-running processes against "
        "inventory collected in the same PID namespace, using the PID and start time to account for PID reuse. "
        "Investigate processes that remain absent across repeated snapshots.",
    ),
    (
        "rootkit_module_hiding",
        "Rootkit",
        "Stealth (formerly Defense Evasion)",
        "https://attack.mitre.org/techniques/T1014/",
        "A concealed kernel module can undermine host monitoring and leave investigators with an incomplete inventory.",
        "Require kernel modules to have signatures from trusted keys where the platform supports enforcement. "
        "Forward module load and unload events off host. Investigate any successfully loaded module missing from "
        "inventory without a matching unload or reboot.",
    ),
    (
        "http_beaconing",
        "Application Layer Protocol: Web Protocols",
        "Command and Control",
        "https://attack.mitre.org/techniques/T1071/001/",
        "Recurring HTTP traffic can provide a channel for remote control of a compromised endpoint.",
        "Join recurring HTTP requests in proxy logs with the originating process from endpoint network events. "
        "Baseline approved polling by application and destination. Investigate recurrent requests from unexpected "
        "processes or to unapproved destinations before taking action on a timing alert.",
    ),
)


def safe_paragraph(document, value):
    # External JSON may contain characters that Word's XML cannot encode.
    document.add_paragraph(INVALID_WORD_TEXT.sub("\ufffd", value))


def research_section(document, notes):
    if notes:
        document.add_heading("Defensive experiment evidence", level=1)
        for line in notes:
            safe_paragraph(document, line)


def network_control_section(document, findings):
    document.add_heading("Module 2 security-control comparison", level=1)
    document.add_paragraph(
        "Each row records execution, evidence, HTTP visibility, observed security records and a detection verdict. "
        "A successful replay with zero logged alerts or notices can have an inconclusive detection verdict when profile coverage is unknown. "
        "The lab timing rule is a separate research comparator."
    )
    table = document.add_table(rows=1, cols=5)
    table.style = "Light Shading Accent 1"
    for cell, value in zip(table.rows[0].cells, ("Tool, capture and run", "HTTP visibility", "Security records", "Detection verdict", "Benign control"), strict=True):
        cell.text = value
    names = {"suricata": "Suricata", "zeek": "Zeek", "beacon_detector": "Lab timing comparator"}
    for result in findings:
        facts = result["raw_output"]
        name = names[result["source"]]
        version = f" {facts['version']}" if facts.get("version") else ""
        digest = facts.get("capture_sha256")
        label = facts["label"]
        name_of_sample = facts.get("sample", label)
        sample = f"{result.get('evidence_origin', 'external')} {name_of_sample}"
        if name_of_sample != label:
            sample += f" ({label})"
        short_id = f" · {digest[:12]}" if digest else ""
        expected = facts.get("expected_http")
        visible = f"{facts['visible_http']}/{expected}" if expected is not None and facts.get("collection_valid", True) else "Unverified"
        if "attributed" not in facts or not facts["collection_valid"]:
            signals = "Timing output" if result["source"] == "beacon_detector" else "Unrecorded"
        else:
            hits = facts["attributed"]
            signals = f"{len(hits)} attributed / {facts['raw_alerts']} logged"
            if hits:
                signals += " · " + ", ".join(sorted({f"{hit['id']} ({hit['class']})" for hit in hits}))
        status = "NOT APPLICABLE" if result["status"] == "n/a" else result["status"].upper()
        execution = ""
        if facts.get("collection"):
            exit_code = facts.get("exit_code")
            exit_text = f" (exit {exit_code})" if exit_code is not None else ""
            evidence = "verified" if facts["collection_valid"] else "unverified"
            execution = f"\n{facts['collection']}{exit_text}; evidence {evidence}"
        values = (f"{name}{version}\n{sample}{short_id}{execution}", visible, signals, status, facts.get("control") or "—")
        for cell, value in zip(table.add_row().cells, values, strict=True):
            cell.text = INVALID_WORD_TEXT.sub("\ufffd", value)
    for result in findings:
        facts = result["raw_output"]
        details = [f"{names[result['source']]} ({facts['label']}) — {result['notes']}"]
        if result.get("evidence_path"):
            details.append(f"Evidence {result['evidence_path']}.")
        if facts.get("capture_sha256"):
            capture_kind = "Replay PCAP" if facts.get("raw_capture_sha256") else "Capture"
            details.append(f"{capture_kind} SHA-256 {facts['capture_sha256']}.")
        if facts.get("raw_capture_sha256"):
            details.append(f"Derived diagnostic input via {facts['replay_operation']} ({facts['replay_tool_version']}). "
                           f"Original PCAP SHA-256 {facts['raw_capture_sha256']}.")
        if facts.get("configuration_sha256"):
            details.append(f"Configuration SHA-256 {facts['configuration_sha256']}.")
        if facts.get("collection"):
            details.append(f"Execution {facts['collection']} (exit {facts.get('exit_code')}). "
                           f"Evidence {'verified' if facts['collection_valid'] else 'unverified'}.")
        if facts.get("coverage_note"):
            details.append(f"Profile scope {facts['coverage_note']}")
        if network := facts.get("network"):
            details.append(f"Ubuntu {network['source']} captured on {network['interface']}. "
                           f"The Kali listener was at {network['target']}:{network.get('port', 8765)}.")
        if facts.get("attributed"):
            details.append(f"First attributed record {facts['attributed'][0]['line']}.")
        safe_paragraph(document, " ".join(details))


def lifecycle_section(document, trial, kinds):
    document.add_heading("Imported lifecycle observations", level=1)

    def paragraph(value):
        safe_paragraph(document, value)

    paragraph(f"Declared evidence origin — {trial.origin.value.upper()}. This input is separate from the primary verdicts.")
    paragraph(f"Lifecycle journal — {trial.path.as_posix()}")
    if trial.journal_sha256:
        paragraph(f"Journal SHA-256 — {trial.journal_sha256}")
    if trial.telemetry_valid:
        paragraph("Telemetry valid under the closed journal checks. Recorded perf loss and BPF failures were zero.")
    else:
        paragraph(f"Telemetry INCONCLUSIVE — {trial.telemetry_issue}")
    if trial.header:
        header = trial.header
        calibration = header.get("module_calibration")
        source = calibration.get("source") if isinstance(calibration, dict) else None
        if source not in ("fallback", "explicit", "provisional", "configured"):
            source = "unrecorded"
        paragraph(f"Kernel — {header['kernel']}. Sampling interval — {header['sample_ms']} ms. "
                  f"Effective module grace — {header['module_grace_ms']} ms. Calibration source — {source}.")
        if source in ("provisional", "configured"):
            for key, label in (("method", "Method"), ("provenance", "Provenance"), ("sample_size", "Calibration samples")):
                value = calibration.get(key)
                if isinstance(value, str) or type(value) is int:
                    paragraph(f"{label} — {value}")
            paragraph("The journal does not establish independent calibration performance.")
    if trial.corroboration_path:
        paragraph(f"Corroboration record — {trial.corroboration_path.as_posix()}")
    if trial.independent_path:
        paragraph(f"Independent evidence — {trial.independent_path.as_posix()}")
    if trial.corroboration_issue:
        paragraph(f"Corroboration unavailable — {trial.corroboration_issue}")
    for kind in kinds:
        title = "Process" if kind == "process" else "Module"
        rows = trial.for_kind(kind)
        if not rows:
            paragraph(f"{title} observations — INCONCLUSIVE. No attributable candidate was recorded. "
                      "This input does not establish a missed detection.")
        for result in rows:
            row = result.raw_output
            target = (f"PID {row['pid']}, start generation {row['start_ns']} ns" if kind == "process"
                      else f"{row['module']}, load generation {row['load_ns']} ns")
            state = ("Confirmed by reviewed corroboration" if result.observation is ObservationStatus.CONFIRMED
                     else "Suspicious candidate")
            paragraph(f"{title} observation — {target} at {row['ts_ns']} ns. "
                      f"{state}. Verdict {result.status.value.upper()}. {result.notes}")


def generate(
    output_dir: Path, transcript: Path, ebpf_log: Path, beacon_log: Path, pcap: Path | None,
    tracee_out_of_box: Path | None = None, tracee_tuned: Path | None = None,
    *, lifecycle_journal: Path | None = None, lifecycle_origin: EvidenceOrigin = EvidenceOrigin.EXTERNAL,
    lifecycle_corroboration: Path | None = None,
    beacon_cutoff: float | None = None, tracee_rows: dict | None = None, research_notes: dict | None = None,
    network_comparison: list[dict] | None = None,
) -> None:
    findings = rootkit_findings(transcript, ebpf_log)
    findings.append(beacon_finding(beacon_log, pcap, cutoff=beacon_cutoff))
    tracee = tracee_rows if tracee_rows is not None else comparison_rows(tracee_out_of_box, tracee_tuned)
    research_notes = research_notes or {}
    lifecycle = (import_journal(lifecycle_journal, lifecycle_origin, lifecycle_corroboration)
                 if lifecycle_journal is not None else None)

    output_dir.mkdir(parents=True, exist_ok=True)
    outputs = [output_dir / f"{entry[0]}.docx" for entry in METADATA]
    summary_path = output_dir / "summary.docx"
    for path in (*outputs, summary_path):
        if path.exists():
            raise FileExistsError(f"{path} already exists; choose a fresh output directory")

    summary = Document()
    summary.add_heading("Detection gap summary", 0)
    summary.add_paragraph(
        "These are experimental observations from the supplied lab evidence, under the recorded tool versions "
        "and kernel configurations. The primary verdicts use archived Module 1 evidence and the supplied "
        "HTTP timing sample. Tracee trials appear separately below."
    )
    if network_comparison:
        summary.add_paragraph("The Module 2 security-control table reports each imported tool and capture separately.")
    table = summary.add_table(rows=1, cols=3)
    table.style = "Light Shading Accent 1"
    for cell, label in zip(table.rows[0].cells, ("Technique", "MITRE ATT&CK", "Status"), strict=True):
        cell.text = label

    references = {}
    for row, path, (_, attack_name, tactic, source, impact, remediation) in zip(findings, outputs, METADATA, strict=True):
        status = row.overall_status.value.upper()
        report = Document()
        report.add_heading(row.technique_name, 0)
        report.add_paragraph(f"MITRE ATT&CK {row.technique_id} · {tactic}")
        reference = f"MITRE ATT&CK — {attack_name} ({row.technique_id}) — {source}"
        report.add_paragraph(reference)
        references[row.technique_id] = reference
        historical_timing = network_comparison and path.stem == "http_beaconing"
        report.add_heading("Historical timing verdict" if historical_timing else "Detection status", level=1)
        report.add_paragraph(status)
        report.add_paragraph("Experimental observation from this lab under the conditions recorded with the evidence.")
        report.add_heading("Supporting evidence", level=1)
        for evidence in row.evidence_paths:
            report.add_paragraph(evidence, style="List Bullet")
        for line in row.notes.splitlines():
            report.add_paragraph(line)
        if row.technique_id == "T1014":
            kind = "process" if path.stem == "rootkit_process_hiding" else "module"
            report.add_paragraph(
                "eBPF provides an independent observation path relative to the userspace-visible process "
                "and module inventories. Both observation paths depend on kernel integrity."
            )
            report.add_heading("Tracee comparison", level=1)
            for mode, verdict, context in tracee[kind]:
                report.add_paragraph(f"{mode} — {verdict}")
                safe_paragraph(report, context)
            if lifecycle:
                lifecycle_section(report, lifecycle, (kind,))
        elif network_comparison:
            network_control_section(report, network_comparison)
        research_section(report, research_notes.get(path.stem))
        report.add_heading("Business impact", level=1)
        report.add_paragraph(impact)
        report.add_heading("Remediation", level=1)
        report.add_paragraph(remediation)
        with path.open("xb") as output:
            report.save(output)
        for cell, value in zip(table.add_row().cells, (row.technique_name, row.technique_id, status), strict=True):
            cell.text = value
        print(f"{row.technique_name}: {status} ({path.as_posix()})")

    summary.add_heading("Supporting evidence", level=1)
    for evidence in dict.fromkeys(path for row in findings for path in row.evidence_paths):
        summary.add_paragraph(evidence, style="List Bullet")
    summary.add_heading("MITRE ATT&CK references", level=1)
    for reference in references.values():
        summary.add_paragraph(reference)
    summary.add_heading("Tracee comparison", level=1)
    comparison = summary.add_table(rows=1, cols=4)
    comparison.style = table.style
    for cell, label in zip(comparison.rows[0].cells, ("Technique", "Mode", "Status", "Trial evidence"), strict=True):
        cell.text = label
    for finding, rows in zip(findings[:2], tracee.values(), strict=True):
        for mode, status, context in rows:
            for cell, value in zip(comparison.add_row().cells, (finding.technique_name, mode, status, context), strict=True):
                cell.text = INVALID_WORD_TEXT.sub("\ufffd", value)
    if lifecycle:
        lifecycle_section(summary, lifecycle, ("process", "module"))
    if network_comparison:
        network_control_section(summary, network_comparison)
    research_section(summary, research_notes.get("summary"))
    with summary_path.open("xb") as output:
        summary.save(output)
    print(f"Summary: {summary_path.as_posix()}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transcript", type=Path, default=EVIDENCE_DIR / "full_demo_transcript.log")
    parser.add_argument("--ebpf-log", type=Path, default=Path("ebpf/ground_truth_logs/ground_truth_run.log"))
    parser.add_argument("--beacon-log", type=Path, help="listener CSV or PCAP with lab check-in observations")
    parser.add_argument("--beacon-pcap", type=Path, help="same-run packet capture to compare against the beacon log")
    parser.add_argument("--tracee-out-of-box", type=Path, help="Tracee out-of-box trial manifest")
    parser.add_argument("--tracee-tuned", type=Path, help="Tracee tuned trial manifest")
    parser.add_argument("--lifecycle-journal", type=Path, help="closed lifecycle JSONL to include separately")
    parser.add_argument("--lifecycle-origin", choices=[origin.value for origin in EvidenceOrigin],
                        help="declared lifecycle origin (default: external)")
    parser.add_argument("--lifecycle-corroboration", type=Path, help="independent lifecycle review JSON")
    parser.add_argument("--output-dir", type=Path, default=Path("docs/reports"))
    args = parser.parse_args()
    if args.lifecycle_journal is None and (args.lifecycle_origin or args.lifecycle_corroboration):
        parser.error("Lifecycle origin and corroboration require --lifecycle-journal")
    beacon_log = args.beacon_log or EVIDENCE_DIR / "beacon_pcap_checkins.csv"
    pcap = args.beacon_pcap
    if args.beacon_log is None and pcap is None:
        pcap = EVIDENCE_DIR / "beacon_pcap_run.pcap"
    try:
        generate(args.output_dir, args.transcript, args.ebpf_log, beacon_log, pcap,
                 args.tracee_out_of_box, args.tracee_tuned, lifecycle_journal=args.lifecycle_journal,
                 lifecycle_origin=EvidenceOrigin(args.lifecycle_origin or "external"),
                 lifecycle_corroboration=args.lifecycle_corroboration)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Report generation failed: {exc}\n")


if __name__ == "__main__":
    main()
