"""Generate the Word gap reports from saved lab evidence."""

import argparse
import sys
from pathlib import Path

from docx import Document

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.adapters.tracee_adapter import comparison_rows
from detection.correlation.saved_evidence import beacon_finding, rootkit_findings

EVIDENCE_DIR = Path("docs/evidence")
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


def generate(
    output_dir: Path, transcript: Path, ebpf_log: Path, beacon_log: Path, pcap: Path | None,
    tracee_out_of_box: Path | None = None, tracee_tuned: Path | None = None,
) -> None:
    findings = rootkit_findings(transcript, ebpf_log)
    findings.append(beacon_finding(beacon_log, pcap))
    tracee = comparison_rows(tracee_out_of_box, tracee_tuned)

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
        report.add_heading("Detection status", level=1)
        report.add_paragraph(status)
        report.add_paragraph("Experimental observation from this lab under the conditions recorded with the evidence.")
        report.add_heading("Supporting evidence", level=1)
        for evidence in row.evidence_paths:
            report.add_paragraph(evidence, style="List Bullet")
        for line in row.notes.splitlines():
            report.add_paragraph(line)
        if row.technique_id == "T1014":
            report.add_paragraph(
                "eBPF provides an independent observation path relative to the userspace-visible process "
                "and module inventories. Both observation paths depend on kernel integrity."
            )
            report.add_heading("Tracee comparison", level=1)
            for mode, verdict, context in tracee["process" if path.stem == "rootkit_process_hiding" else "module"]:
                report.add_paragraph(f"{mode} — {verdict}")
                report.add_paragraph(context)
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
                cell.text = value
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
    parser.add_argument("--output-dir", type=Path, default=Path("docs/reports"))
    args = parser.parse_args()
    beacon_log = args.beacon_log or EVIDENCE_DIR / "beacon_pcap_checkins.csv"
    pcap = args.beacon_pcap
    if args.beacon_log is None and pcap is None:
        pcap = EVIDENCE_DIR / "beacon_pcap_run.pcap"
    try:
        generate(args.output_dir, args.transcript, args.ebpf_log, beacon_log, pcap,
                 args.tracee_out_of_box, args.tracee_tuned)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Report generation failed: {exc}\n")


if __name__ == "__main__":
    main()
