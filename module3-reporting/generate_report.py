"""Generate the Word gap reports from saved lab evidence."""

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.adapters.tracee_adapter import comparison_rows
from detection.beacon_detector import pcap_check_ins, read_csv
from detection.correlation.lifecycle_evidence import import_journal
from detection.correlation.saved_evidence import beacon_finding, kernel_walkthrough, rootkit_findings
from detection.detection_result import EvidenceOrigin, ObservationStatus
from detection.run_manifest import fingerprint
from report_layout import document as styled_document, measurement, row as table_row, table as styled_table, topology

EVIDENCE_DIR = Path("docs/evidence")
INVALID_WORD_TEXT = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
VERDICTS = {
    "DETECTED": "The evaluated control produced the required finding under this trial's stated criteria. A timing flag on a labelled benign sample is a false positive.",
    "PARTIAL": "A related or incomplete finding was recorded. It did not establish full attribution to the tested behaviour.",
    "MISSED": "The evaluated control produced no qualifying finding in this completed, applicable positive trial. This is a result for this test and profile.",
    "INCONCLUSIVE": "The trial cannot support a detection conclusion. Check the row for evidence, visibility or profile limits.",
    "NOT RUN": "No executed trial is available for this control.",
    "NOT APPLICABLE": "The behaviour was outside the recorded profile's scope, or an expected negative was recorded on a labelled benign control.",
}
OBJECTIVES = (
    "Assess whether the archived host controls identified a process that disappeared from the conventional inventory while independent evidence showed it was still running.",
    "Assess whether the archived host controls identified module self-hiding after the module disappeared from the conventional inventory.",
    "Measure the visibility and detection coverage of the evaluated controls for labelled HTTP recordings. Separate the external controls from the lab timing comparator.",
)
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


def research_section(document, notes, heading="Selected-run observations"):
    if notes:
        document.add_heading(heading, level=1)
        for line in notes:
            safe_paragraph(document, line)


def archive_kernel_section(document, view):
    document.add_heading("Observed evidence", level=1)
    document.add_paragraph("Table. Archived observations before, during and after the experiment", style="Caption")
    timeline = styled_table(document, ("Stage", "Recorded observation"), (.18, .82))
    for label, entries in (("Before", view["before"]), ("During", view["conventional"]), ("After", view["after"])):
        table_row(timeline, (label, "\n".join(entries) or "Unrecorded in this archive"))
    document.add_paragraph("Table. Conventional and independent views during the experiment", style="Caption")
    comparison = styled_table(document, ("Conventional inventory", "Independent and corroborating observations"), (.44, .56))
    table_row(comparison, tuple("\n".join(view[key]) or "Unrecorded" for key in ("conventional", "independent")))
    document.add_paragraph("eBPF provides an independent observation path relative to userspace inventories. Both paths depend on kernel integrity.")
    document.add_paragraph("Table. Archived defensive-tool findings", style="Caption")
    controls = styled_table(document, ("Control", "Recorded finding"), (.25, .75))
    for observation in view["tools"]:
        name, _, finding = observation.partition(":")
        table_row(controls, (name, finding.strip()))


def archive_network_section(document, listener, capture):
    document.add_heading("Observed evidence", level=1)
    if capture is None:
        document.add_paragraph("A single timing view was supplied. No paired listener and capture comparison is available.")
        return
    packets = list(pcap_check_ins(capture))
    endpoints = sorted({(client, target, port) for (client, _, target, port), _ in packets})
    if endpoints:
        topology(document, "\n".join(sorted({item[0] for item in endpoints})),
                 "\n".join(sorted({f"{target}:{port}" for _, target, port in endpoints})),
                 "Endpoint addresses come from the PCAP used for the timing finding.")
    if listener.suffix.lower() in {".pcap", ".pcapng"}:
        document.add_paragraph("Both inputs are packet captures. Listener CSV evidence was not supplied.")
        return
    arrivals = [stamp for stamps in read_csv(listener).values() for stamp in stamps]
    document.add_paragraph("Figure. Listener and packet-capture reconciliation", style="Caption")
    measurement(document, "Listener CSV", len(arrivals), len(arrivals))
    measurement(document, "PCAP requests", len(packets), len(arrivals))
    if arrivals:
        document.add_paragraph(f"First listener timestamp {min(arrivals).isoformat()}. Last {max(arrivals).isoformat()}.")


def selected_network_section(document, selected):
    if not selected.get("views"):
        if selected.get("status") == "INCONCLUSIVE":
            research_section(document, [f"INCONCLUSIVE. {selected.get('reason', '')}"], "Selected timing evidence")
        return
    document.add_heading("Selected timing evidence", level=2)
    safe_paragraph(document, f"Scope: {selected['label']}. Assessment: {selected['status']}. "
                   f"{selected.get('reason') or selected.get('control') or ''}")
    counts = {view: sum(item["raw_output"]["check_ins"] for item in results) if results else None
              for view, results in selected["views"].items()}
    document.add_paragraph("Figure. Supplied listener and packet-capture observations", style="Caption")
    for key, label in (("csv", "Listener CSV"), ("pcap", "PCAP requests")):
        value = counts.get(key)
        measurement(document, label, value, counts.get("csv"))


def network_figures(document, findings):
    grouped = {}
    for result in findings:
        facts = result["raw_output"]
        digest = facts.get("raw_capture_sha256") or facts.get("capture_sha256")
        if digest is None:
            continue
        key = (result.get("evidence_origin", "external"), facts.get("sample", facts["label"]), facts["label"], digest)
        grouped.setdefault(key, []).append(result)
    if not grouped:
        return
    document.add_heading("Selected comparison recordings", level=1)
    for (origin, sample, label, _), results in grouped.items():
        document.add_heading(INVALID_WORD_TEXT.sub("\ufffd", f"{sample} · {label} · {origin}"), level=2)
        samples = [result["raw_output"] for result in results]
        packet_views = [entry for entry in samples if "pcap_http" in entry]
        listener_counts = {entry["listener_http"] for entry in packet_views if "listener_http" in entry}
        packet_counts = {entry["pcap_http"] for entry in packet_views}
        endpoints = {tuple(endpoint) for entry in packet_views for endpoint in entry.get("http_endpoints", [])}
        if endpoints:
            interfaces = sorted({entry["network"]["interface"] for entry in packet_views if entry.get("network")})
            topology(document, "\n".join(sorted({entry[0] for entry in endpoints})),
                     "\n".join(sorted({f"{target}:{port}" for _, target, port in endpoints})),
                     f"Recorded capture interface: {', '.join(interfaces)}." if interfaces else "Endpoints recorded in the capture.")
        document.add_paragraph("Figure. Listener and packet-capture reconciliation", style="Caption")
        if len(packet_counts) == 1 and len(listener_counts) <= 1:
            listener = next(iter(listener_counts), None)
            packets = packet_counts.pop()
            measurement(document, "Listener CSV", listener, listener)
            measurement(document, "PCAP requests", packets, listener)
        else:
            document.add_paragraph("Reconciled counts are unavailable for this comparison recording.")
        document.add_paragraph("Figure. HTTP visibility by external control", style="Caption")
        for result in results:
            if result["source"] == "beacon_detector":
                continue
            facts = result["raw_output"]
            valid = facts.get("collection_valid")
            measurement(document, {"suricata": "Suricata", "zeek": "Zeek"}[result["source"]],
                        facts.get("visible_http") if valid else None, facts.get("expected_http") if valid else None)


def network_control_section(document, findings):
    document.add_heading("Module 2 security-control comparison", level=1)
    document.add_paragraph(
        "Each row records execution, evidence, HTTP visibility, observed security records and a detection verdict. "
        "A successful replay with zero logged alerts or notices can have an inconclusive detection verdict when profile coverage is unknown. "
        "The lab timing rule is a separate research comparator."
    )
    document.add_paragraph("Table. Independent security controls and the timing research comparator", style="Caption")
    table = styled_table(document, ("Tool, sample and execution", "HTTP visibility", "Security records", "Detection verdict", "Benign control"),
                         (.32, .12, .20, .19, .17))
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
        table_row(table, tuple(INVALID_WORD_TEXT.sub("\ufffd", value) for value in values))


def network_references(document, findings):
    names = {"suricata": "Suricata", "zeek": "Zeek", "beacon_detector": "Lab timing comparator"}
    document.add_heading("Comparison evidence and attribution", level=2)
    for result in findings:
        facts = result["raw_output"]
        details = [f"{names[result['source']]} ({facts.get('sample', facts['label'])}) — {result['notes']}"]
        if result.get("timestamp"):
            details.append(f"Result recorded {result['timestamp']}.")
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
        for role in ("rules", "policy", "policy_inventory"):
            location = facts.get("files", {}).get(role)
            if location and facts.get(f"{role}_sha256"):
                details.append(f"{role.replace('_', ' ').title()} SHA-256 {facts[f'{role}_sha256']}. Evidence {location}.")
        if facts.get("collection"):
            details.append(f"Execution {facts['collection']} (exit {facts.get('exit_code')}). "
                           f"Evidence {'verified' if facts['collection_valid'] else 'unverified'}.")
        if "elapsed_seconds" in facts:
            details.append(f"Measured offline replay attempt {facts['elapsed_seconds']:g} s.")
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


def provenance_section(report, context):
    if not context:
        return
    run = context["run"]
    report.add_heading("Experiment provenance", level=2)
    safe_paragraph(report, f"Report run {context['report_id']}. Evidence run {run['id']} ({run['mode']}).")
    safe_paragraph(report, f"Started {run.get('started_at') or 'unrecorded'}. "
                   f"Ended {run.get('ended_at') or 'recorded on completion in the manifest'}. ")
    environment = run.get("environment", {})
    if environment:
        safe_paragraph(report, f"Analysis host: {environment.get('platform', 'unrecorded')}. "
                       f"Kernel or system release: {environment.get('kernel', 'unrecorded')}. "
                       + ", ".join(f"{tool} {version or 'unrecorded'}" for tool, version in environment.get("versions", {}).items()))
    if source := context.get("source"):
        safe_paragraph(report, f"Source run directory {source['path']}. Manifest SHA-256 {source['manifest_sha256']}.")


def generate(
    output_dir: Path, transcript: Path, ebpf_log: Path, beacon_log: Path, pcap: Path | None,
    tracee_out_of_box: Path | None = None, tracee_tuned: Path | None = None,
    *, lifecycle_journal: Path | None = None, lifecycle_origin: EvidenceOrigin = EvidenceOrigin.EXTERNAL,
    lifecycle_corroboration: Path | None = None,
    beacon_cutoff: float | None = None, tracee_rows: dict | None = None, research_notes: dict | None = None,
    network_comparison: list[dict] | None = None, archived_primary=False, research_sections=None,
    selected_network=None, report_context=None,
) -> None:
    findings = rootkit_findings(transcript, ebpf_log)
    _, walkthroughs = kernel_walkthrough(transcript, [finding.to_dict() for finding in findings])
    findings.append(beacon_finding(beacon_log, pcap, cutoff=beacon_cutoff))
    tracee = tracee_rows if tracee_rows is not None else comparison_rows(tracee_out_of_box, tracee_tuned)
    research_notes = research_notes or {}
    research_sections = research_sections or {}
    selected_network = selected_network or {}
    lifecycle = (import_journal(lifecycle_journal, lifecycle_origin, lifecycle_corroboration)
                 if lifecycle_journal is not None else None)

    output_dir.mkdir(parents=True, exist_ok=True)
    outputs = [output_dir / f"{entry[0]}.docx" for entry in METADATA]
    summary_path = output_dir / "summary.docx"
    for path in (*outputs, summary_path):
        if path.exists():
            raise FileExistsError(f"{path} already exists; choose a fresh output directory")

    summary = styled_document("Detection gap summary", "Research findings across kernel and network experiments")
    research_section(summary, ["Evaluate visibility, attribution and detection coverage against labelled lab evidence. "
                               "The tables use separate evidence scopes and do not produce a combined verdict."], "Experiment objective")
    research_section(summary, ["The kernel archive compares conventional inventories with independent observations and existing tools. "
                               "Network replay compares application and packet evidence, external HTTP visibility and attributable security records. "
                               "Any live network workloads in the selected comparison are benign controls."], "Lab configuration and methodology")
    summary.add_heading("Historical archived findings" if archived_primary else "Kernel archive and supplied timing findings", level=1)
    summary.add_paragraph("The two kernel rows summarize the archived host controls. The HTTP row summarizes "
                          + ("the archived" if archived_primary else "the supplied") + " timing comparator only.")
    summary.add_paragraph("Table. Primary verdicts by technique", style="Caption")
    table = styled_table(summary, ("Technique", "MITRE ATT&CK", "Status"), (.64, .18, .18))

    references = {}
    for row, path, (_, attack_name, tactic, source, impact, remediation), objective in zip(findings, outputs, METADATA, OBJECTIVES, strict=True):
        status = row.overall_status.value.upper()
        kernel = row.technique_id == "T1014"
        report = styled_document(row.technique_name, f"MITRE ATT&CK {row.technique_id} · {tactic}")
        reference = f"MITRE ATT&CK — {attack_name} ({row.technique_id}) — {source}"
        references[row.technique_id] = reference
        historical_timing = archived_primary and not kernel
        heading = ("Historical timing verdict" if historical_timing else
                   "Historical archived verdict" if archived_primary and kernel else "Detection status")
        scope = "Archived host controls" if kernel else "Archived timing comparator" if historical_timing else "Supplied timing comparator"
        lead = report.add_paragraph()
        lead.add_run(f"{status}  ").bold = True
        lead.add_run(scope)
        research_section(report, [objective], "Experiment objective")
        report.add_heading("Lab configuration", level=1)
        if kernel:
            report.add_paragraph("Archived Linux host experiment. The tested subject and the inventory observations came from the same recorded host. "
                                 "The archive does not establish an exact kernel release or a complete tool inventory.")
        else:
            report.add_paragraph("The primary timing finding uses the input labelled below. Selected comparison recordings have their own topology and evidence scope.")
        research_section(report, [
            "Compare the conventional inventory, archived eBPF events and corroborating observations before interpreting baseline scanner findings."
            if kernel else
            "Compare eligible HTTP requests across the supplied evidence. Assess Suricata alerts and Zeek notices only under reviewed profiles, with attribution to a captured transaction. Timing regularity is a separate research signal."
        ], "Methodology")
        if kernel:
            kind = "process" if path.stem == "rootkit_process_hiding" else "module"
            archive_kernel_section(report, walkthroughs[kind])
        else:
            report.add_heading("Historical timing recording" if historical_timing else "Supplied timing recording", level=2)
            archive_network_section(report, beacon_log, pcap)
        report.add_heading("Detection results", level=1)
        report.add_heading(heading, level=2)
        report.add_paragraph(status)
        report.add_paragraph(VERDICTS.get(status, "See the recorded trial evidence."))
        if kernel:
            report.add_heading("Tracee comparison", level=1)
            for mode, verdict, context in tracee[kind]:
                report.add_paragraph(f"{mode} — {verdict}")
                safe_paragraph(report, context)
            if lifecycle:
                lifecycle_section(report, lifecycle, (kind,))
        else:
            selected_network_section(report, selected_network)
            if network_comparison:
                network_figures(report, network_comparison)
                network_control_section(report, network_comparison)
            else:
                research_section(report, ["NOT RUN in this report. No external control comparison was supplied."], "Module 2 security-control comparison")
        research_section(report, research_notes.get(path.stem))
        for title, lines in research_sections.items():
            if not kernel or title == "Calibration provenance":
                research_section(report, lines, title)
        research_section(report, [walkthroughs[kind]["finding"]["notes"].splitlines()[-1] if kernel else
                                  "HTTP visibility alone does not establish detection. Regular legitimate polling can trigger the timing comparator."], "Identified gaps")
        report.add_heading("Limitations and Business impact", level=1)
        report.add_paragraph("Findings apply to the recorded inputs, tool versions and profiles. The lab trials do not establish general product performance.")
        report.add_paragraph(impact)
        report.add_heading("Defensive recommendations and Remediation", level=1)
        report.add_paragraph(remediation)
        report.add_heading("Appendix · Supporting evidence", level=1)
        safe_paragraph(report, reference)
        for evidence in row.evidence_paths:
            report.add_paragraph(evidence, style="List Bullet")
            safe_paragraph(report, f"SHA-256 {fingerprint(Path(evidence))}")
        for line in row.notes.splitlines():
            safe_paragraph(report, line)
        if not kernel and network_comparison:
            network_references(report, network_comparison)
        provenance_section(report, report_context)
        with path.open("xb") as output:
            report.save(output)
        table_row(table, (row.technique_name, row.technique_id, status))
        print(f"{row.technique_name}: {status} ({path.as_posix()})")

    summary.add_heading("Tracee comparison", level=1)
    summary.add_paragraph("Table. Tracee modes and their own trial outcomes", style="Caption")
    comparison = styled_table(summary, ("Technique", "Mode", "Status", "Trial evidence"), (.21, .15, .17, .47))
    for finding, rows in zip(findings[:2], tracee.values(), strict=True):
        for mode, status, context in rows:
            table_row(comparison, tuple(INVALID_WORD_TEXT.sub("\ufffd", value) for value in (finding.technique_name, mode, status, context)))
    if lifecycle:
        lifecycle_section(summary, lifecycle, ("process", "module"))
    if network_comparison:
        network_control_section(summary, network_comparison)
    selected_network_section(summary, selected_network)
    research_section(summary, research_notes.get("summary"))
    for title, lines in research_sections.items():
        research_section(summary, lines, title)
    research_section(summary, ["Unattributed scanner warnings and regular HTTP timing have limited diagnostic value on their own. "
                               "Kernel evidence shares trust in the host kernel. The network trials cover specific recordings and profiles."],
                     "Detection gaps and limitations")
    research_section(summary, ["Correlate still-running kernel tasks or modules with inventories and preserve host telemetry off system. "
                               "Correlate recurring HTTP with endpoint process identity and reviewed destination baselines."],
                     "Defensive recommendations")
    summary.add_heading("How to read the verdicts", level=1)
    for verdict, meaning in VERDICTS.items():
        p = summary.add_paragraph()
        p.add_run(f"{verdict}. ").bold = True
        p.add_run(meaning)
    summary.add_heading("Appendix · Supporting evidence", level=1)
    for evidence in dict.fromkeys(path for row in findings for path in row.evidence_paths):
        summary.add_paragraph(evidence, style="List Bullet")
        safe_paragraph(summary, f"SHA-256 {fingerprint(Path(evidence))}")
    for reference in references.values():
        safe_paragraph(summary, reference)
    if network_comparison:
        network_references(summary, network_comparison)
    provenance_section(summary, report_context)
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
