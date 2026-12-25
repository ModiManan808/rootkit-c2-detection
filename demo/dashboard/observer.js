const byId = id => document.getElementById(id);
const controls = { suricata: "Suricata", zeek: "Zeek", beacon_detector: "Timing comparator" };
const verdict = value => value === "n/a" ? "NOT APPLICABLE" : (value || "—").toUpperCase();

function node(tag, text) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  return item;
}

function detail(label, text) {
  const item = node("details");
  item.dataset.label = label;
  item.append(node("summary", label), node("pre", text));
  return item;
}

function table(headers, rows, label) {
  const box = node("div");
  box.className = "table-wrap";
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", label);
  box.tabIndex = 0;
  const grid = node("table");
  const head = grid.createTHead().insertRow();
  for (const label of headers) {
    const cell = node("th", label);
    cell.scope = "col";
    head.append(cell);
  }
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) row.insertCell().textContent = value ?? "—";
  }
  box.append(grid);
  return box;
}

function comparison(rows) {
  return table(["Control", "Sample", "Execution", "Evidence", "HTTP", "Security records", "Verdict", "Benign outcome"],
    rows.map(row => {
      const f = row.raw_output;
      const timing = row.source === "beacon_detector";
      const sample = (f.sample || f.label || "").replaceAll("-", " ");
      const mode = f.network ? "Two-VM benign" : row.evidence_origin;
      const proven = f.collection_valid;
      return [controls[row.source], `${mode} · ${sample}`,
        timing ? "Computed" : (f.collection || "not-run") + (f.exit_code == null ? "" : ` (exit ${f.exit_code})`),
        timing ? "PCAP timing" : (proven ? "Verified" : "Unverified"),
        !timing && proven && f.expected_http != null ? `${f.visible_http}/${f.expected_http}` : "—",
        proven ? `${f.raw_alerts} logged · ${f.attributed.length} attributed` : "—",
        verdict(row.status), f.control];
    }), "Network control comparison");
}

let archiveData;
let technique = "process";
let networkMode = "network-live";
let lastData;
let requestPending = false;

function renderArchive(archive) {
  archiveData = archive;
  const studies = [];
  for (const [kind, guide] of Object.entries(archive.walkthroughs)) {
    const finding = guide.finding;
    const study = node("article");
    study.className = "findings-panel";
    study.append(node("h3", finding.technique_name), node("strong", verdict(finding.overall_status)));
    const views = node("div");
    views.className = "kernel-branches";
    views.append(evidenceColumn("Conventional inventory", guide.conventional, "Inventory observation unavailable."),
      evidenceColumn("Independent observations", guide.independent, "Independent observation unavailable."));
    study.append(views, node("p", kind === "process"
      ? "The independent records corroborate the hidden process. Related scanner warnings did not identify its PID."
      : "The independent records corroborate the module load. A load record alone does not detect self-hiding."),
    detail("Archived tool findings and source files", [...guide.tools, ...finding.evidence_paths].join("\n")));
    studies.push(study);
  }
  const network = node("article");
  network.className = "findings-panel";
  network.append(node("h3", archive.beacon.technique_name), node("strong", verdict(archive.beacon.overall_status) + " by the timing comparator"),
    node("p", "Listener and packet-capture counts agree by source. Repetitive timing can also occur in legitimate traffic."),
    ...(archive.beacon_started_at ? [node("p", "First recorded listener request " + archive.beacon_started_at + " · loopback")] : []),
    detail("Archived HTTP measurements and source files", [archive.beacon.notes, ...archive.beacon.evidence_paths].join("\n")));
  const toolRows = Object.values(archive.walkthroughs).flatMap(({finding, tools}) => kernelToolNames.slice(0, 3).map(name => {
    const key = name.toLowerCase();
    const recorded = tools.find(line => line.startsWith(key + " ("));
    const version = key === "rkhunter" ? finding.notes.match(/Archived tool context: rkhunter ([^.\s]+(?:\.\d+)*)(?:\.|\s)/)?.[1] : null;
    const missed = finding.missed_by.includes(key);
    return [name, version || "Unrecorded", finding.technique_name, "Saved output", recorded?.split("): ")[1] || "Unrecorded",
      key === "auditd" ? "Module load rule" : "Host scan", missed ? "MISSED" : "Related signal only"];
  }));
  toolRows.push(...["Tracee", "Suricata", "Zeek"].map(name =>
    [name, "Unrecorded", "No result in primary archive", "No result supplied", "Unavailable", "Unverified", "Unavailable"]));
  byId("results").append(node("p", "The kernel archive does not record the exact host release or execution date."),
    ...studies, network, table(
    ["External control", "Version", "Evidence", "Execution", "Observation", "Scope", "Detection"],
    toolRows, "Historical external controls"));
  renderKernel();
}

function evidenceColumn(title, lines, missing) {
  const section = node("div");
  section.className = "evidence-column";
  section.append(node("h3", title));
  for (const line of lines.length ? lines : [missing]) section.append(node("p", line));
  return section;
}

const kernelToolNames = ["auditd", "Chkrootkit", "Rkhunter", "Tracee"];
const kernelToolRoles = {
  auditd: "Checks whether the configured audit rule logged module loads in the observation window.",
  Chkrootkit: "Scans the host for known rootkit indicators. Warnings require review and attribution.",
  Rkhunter: "Checks system files and known indicators. Its warnings provide host context.",
  Tracee: "Records selected kernel events so the benign process can be independently observed.",
};
const liveKernel = job => job?.mode === "kernel-observe" || job?.mode === "kernel-baseline";

function kernelTool(name, status, source, observation, duration, output) {
  const card = node("article");
  card.append(node("h3", name), node("strong", status), node("p", observation),
    node("small", source), node("small", duration));
  card.append(node("p", kernelToolRoles[name]));
  if (output) card.append(detail(name + " output", output));
  return card;
}

function renderKernel(data = lastData) {
  if (!archiveData) return;
  const source = byId("kernel-source").value;
  const process = technique === "process";
  const guide = archiveData.walkthroughs?.[technique];
  const job = liveKernel(data?.selected) ? data.selected : null;
  let subject = "", conventional = [], independent = [], messages = [];
  let status = "", comparisonText = "", elapsed = "Elapsed time unavailable";
  let bccStatus = "";
  let tools = kernelToolNames.map(name => kernelTool(name, source === "live" ? "Not run" : "No result supplied",
    source === "live" ? "Live benign observation" : "Selected evidence", "No tool result available.", "Duration unavailable"));
  let supporting = [];

  byId("kernel-live").hidden = source !== "live";
  if (source === "archive" && guide) {
    const inventory = process ? "ps" : "lsmod";
    const identity = guide.conventional.join(" ").match(process ? /ps -p (\d+)/ : /\b(\w+)\s+ABSENT/);
    const event = guide.independent.find(line => line.startsWith(process ? "[eBPF cross-view] fork:" : "[eBPF cross-view] module load:"));
    const stamp = event?.match(/\bts=(\d+)/)?.[1];
    const corroboration = guide.independent.find(line => line.startsWith("/proc/"));
    subject = identity ? (process ? "PID " : "Module ") + identity[1] : "Object identity unrecorded";
    conventional = [
      ...(process && guide.before.length ? ["Visible in the starting ps snapshot"] : []),
      ...(guide.conventional.length ? ["Absent from " + inventory + " during the trial", "Inventory timestamp unrecorded"] : []),
    ];
    if (event) independent.push(process ? "eBPF recorded the process fork" : "eBPF recorded the corresponding module load");
    if (event) independent.push(stamp ? "Kernel clock · " + stamp + " ns" : "Event timestamp unrecorded");
    if (corroboration) independent.push(process ? "Direct /proc access confirmed the PID was alive" : "An independent system check corroborated the load");
    comparisonText = guide.conventional.length && event && corroboration
      ? "Corroborated discrepancy in the historical inventory. Archived tool outcome: " + verdict(guide.finding.overall_status) + "."
      : "The archive lacks one or more observations needed to compare these views.";
    status = "Historical archive";
    messages = [...guide.before, ...guide.conventional, ...guide.independent, ...guide.after];
    supporting = [detail("Historical evidence and provenance", [guide.finding.notes, ...guide.finding.evidence_paths].join("\n"))];
    tools = kernelToolNames.map(name => {
      const key = name.toLowerCase();
      const excerpts = guide.tools.filter(line => line.toLowerCase().startsWith(key + " (") ||
        key === "chkrootkit" && line.startsWith("Related chkrootkit"));
      if (!excerpts.length) return kernelTool(name, "No archived trial", status, "No result in this archive.", "Duration unavailable");
      const main = excerpts[0].split(": ").slice(1).join(": ");
      const observation = excerpts.length > 1 ? "Related warning without PID attribution."
        : main.startsWith("MISSED") ? "No matching record." : main.startsWith("does not mention") ? "No matching PID in the output." : main;
      const scan = key === "rkhunter" && archiveData.rkhunter_checkpoint;
      const log = archiveData.logs[key === "auditd" ? "auditd_module_load.log" : "rkhunter_full_scan.log"];
      return kernelTool(name, "Recorded historical output", status, observation, scan ? "Observed running for at least " + scan : "Duration unrecorded",
        [...excerpts, ...(log && key !== "chkrootkit" ? [log] : [])].join("\n\n"));
    });
  } else if (source === "imported") {
    const imported = archiveData.imported_kernel;
    status = imported ? "Imported lifecycle evidence · " + imported.origin + " · " + imported.id : "Imported evidence unavailable";
    comparisonText = imported
      ? imported.telemetry_issue ? "Inconclusive telemetry. " + imported.telemetry_issue : "No comparable object was recorded for this technique."
      : "Start the dashboard with a finalized lifecycle analysis run to view imported evidence.";
    if (imported) {
      const rows = imported.findings[technique] || [];
      for (const result of rows) {
        const f = result.raw_output;
        const object = process ? "PID " + f.pid : "Module " + f.module;
        conventional.push(object + " · absent from " + (f.missing_from || ["/proc"]).join(", "));
        independent.push(object + " · " + f.event + " · kernel clock " + f.ts_ns + " ns");
        messages.push((result.observation === "confirmed" ? "Corroborated: " : "Candidate: ") + result.notes);
      }
      if (rows.length && !imported.telemetry_issue) {
        const confirmed = rows.filter(result => result.observation === "confirmed").length;
        comparisonText = confirmed ? confirmed + " corroborated discrepancy record(s). Other candidates require independent review."
          : "Candidate records require independent corroboration.";
      }
      if (imported.corroboration_issue) messages.push(imported.corroboration_issue);
      supporting = [detail("Imported evidence and provenance", [imported.journal, imported.journal_sha256,
        imported.corroboration, imported.manifest_sha256].filter(Boolean).join("\n"))];
    }
  } else if (source === "live") {
    const progress = job ? data.tracee_progress : null;
    const records = job ? data.kernel : null;
    const trial = records?.["tracee/" + job.settings.tracee + "/trial.json"];
    const bcc = records?.["lifecycle/status.json"];
    const runner = progress?.conventional;
    const event = progress?.independent;
    status = job ? explain(job, data.active) : "Live benign sensor observation";
    subject = runner ? "Benign PID " + runner.pid : "Ordinary-process workload";
    elapsed = typeof progress?.elapsed === "number" ? "Tracee elapsed · " + progress.elapsed.toFixed(1) + " s" : elapsed;
    if (runner) conventional = [runner.command, "Started " + runner.started_at,
      ...(runner.exited_at ? ["Exit " + runner.exit_code + " · " + runner.exited_at] : [])];
    if (event) independent = [event.type + " · PID " + event.pid,
      event.recorded_ns ? "Tracee timestamp · " + event.recorded_ns + " ns" : "Event timestamp unavailable",
      "Seen " + event.seen_at];
    else if (trial?.workload_line) independent = ["Matched event in events.jsonl · line " + trial.workload_line];
    const match = runner && event && runner.pid === event.pid;
    comparisonText = match ? "Same benign PID observed by the runner and Tracee. " +
      (trial?.status === "NOT APPLICABLE" ? "Collection verified." : "Preview only until final evidence is available.")
      : "A same-PID comparison needs both current-run observations.";
    comparisonText += " This is a sensor check.";
    if (match && trial?.status === "INCONCLUSIVE") comparisonText = "Same benign PID in the preview. Final Tracee collection is inconclusive.";
    const phase = trial ? ({"NOT RUN": "Not run", "NOT APPLICABLE": "Benign event collection verified",
      INCONCLUSIVE: "Inconclusive"}[trial.status] || trial.status) : job && ["failed", "interrupted"].includes(job.state)
      ? "Run " + job.state : progress?.phase || "No current result";
    tools[3] = kernelTool("Tracee", phase, "Live benign observation", [trial?.reason, "Signature readiness unverified."].filter(Boolean).join(" "),
      typeof progress?.elapsed === "number" ? progress.elapsed.toFixed(1) + " s measured" : "Duration unavailable",
      progress?.diagnostics || trial?.reason);
    bccStatus = bcc ? `Custom BCC collector · ${bcc.status === "not-run" ? "blocked before collection" : bcc.status}` : "Custom BCC collector · no current result";
    if (bcc?.reason) messages.push(bccStatus + " · " + bcc.reason);
    if (progress) messages.push(progress.at + " · " + progress.phase);
    if (trial) messages.push(trial.lost_events == null ? "Tracee loss count unavailable." : "Tracee reported " + trial.lost_events + " lost events.");
    if (job && data.kernel_console) messages.push(data.kernel_console);
    if (progress?.diagnostics) messages.push(progress.diagnostics);
    if (job?.mode === "kernel-baseline") {
      for (const [index, key] of ["auditd", "chkrootkit", "rkhunter"].entries()) {
        const current = data.baseline_tools?.[key];
        if (!current) continue;
        const name = kernelToolNames[index];
        const label = current.status[0].toUpperCase() + current.status.slice(1).replaceAll("-", " ");
        const duration = typeof current.elapsed === "number" ? `${current.elapsed.toFixed(1)} s measured` : "Duration unavailable";
        const observations = [current.reason, current.indicators == null ? null : `${current.indicators} general indicators.`].filter(Boolean);
        const window = current.observation_window?.join(" to ");
        const output = [window ? `Audit query window (UTC) ${window}` : null, current.preview].filter(Boolean).join("\n");
        const card = kernelTool(name, label, `${current.readiness}. Run ${current.run_id}`, observations.join(" ") || "Collecting host-level evidence.", duration, output);
        for (const path of current.evidence || []) {
          const link = node("a", path.split("/").at(-1));
          link.href = evidenceURL(path);
          card.append(link, document.createTextNode(" "));
        }
        tools[index] = card;
        messages.push(`${current.ended_at || current.started_at || ""} ${name} · ${label} · ${duration}`);
        if (current.preview) messages.push(current.preview);
      }
    }
  }
  byId("kernel-run").hidden = source !== "live";
  byId("rootkit-evidence").replaceChildren(...supporting);
  byId("kernel-subject").textContent = subject;
  byId("kernel-elapsed").textContent = elapsed;
  byId("kernel-status").textContent = status;
  byId("kernel-console").textContent = messages.filter(Boolean).join("\n") || "No observations available for this source.";
  byId("kernel-comparison").textContent = comparisonText || "Evidence unavailable.";
  byId("kernel-bcc").hidden = !bccStatus;
  byId("kernel-bcc").textContent = bccStatus;
  byId("kernel-branches").replaceChildren(
    evidenceColumn("Conventional view", conventional, "No conventional measurement available."),
    evidenceColumn("Independent view", independent, "No independent observation available."),
  );
  const toolsPanel = byId("kernel-tools");
  const open = new Set([...toolsPanel.querySelectorAll("details[open]")].map(item => item.dataset.label));
  const focused = toolsPanel.contains(document.activeElement) ? document.activeElement.closest("details")?.dataset.label : null;
  toolsPanel.replaceChildren(...tools);
  for (const item of toolsPanel.querySelectorAll("details")) {
    item.open = open.has(item.dataset.label);
    if (focused === item.dataset.label) item.querySelector("summary").focus({preventScroll: true});
  }
}

function networkElapsed(data, events) {
  const done = events.findLast(event => event.kind === "run-ended")?.data.elapsed_seconds;
  if (typeof done === "number") return done;
  const job = data.selected?.mode === networkMode ? data.selected : null;
  const topology = events.find(event => event.kind === "topology")?.data;
  if (job?.activity === "report") return null;
  const start = Date.parse(topology?.started_at || job?.started);
  const stop = job?.finished ? Date.parse(job.finished) : Date.now();
  return Number.isFinite(start) && stop >= start ? (stop - start) / 1000 : null;
}

function networkEvents(data) {
  return !data.modes || data.selected?.mode === networkMode ? data.events : [];
}

function updateNetworkElapsed() {
  if (!lastData) return;
  const value = networkElapsed(lastData, networkEvents(lastData));
  byId("network-elapsed").textContent = value === null ? "Elapsed time unavailable" : value.toFixed(1) + " s elapsed";
}

function requestTimeline(sample, requests) {
  const panel = byId("network-requests");
  const captured = sample?.request_times?.length;
  const times = (captured ? sample.request_times : requests.map(row => row.timestamp))
    .filter(time => Number.isFinite(Date.parse(time))).sort();
  if (!times.length) {
    panel.replaceChildren(node("p", "Request timestamps will appear when captured evidence is available."));
    return;
  }
  const start = Date.parse(times[0]);
  const span = Date.parse(times.at(-1)) - start;
  const track = node("div");
  track.className = "request-track";
  track.setAttribute("role", "img");
  track.setAttribute("aria-label", times.length + " captured requests across " + (span / 1000).toFixed(2) + " seconds");
  for (const stamp of times) {
    const point = node("span");
    point.style.left = (span ? 100 * (Date.parse(stamp) - start) / span : 0) + "%";
    point.title = stamp;
    track.append(point);
  }
  const source = captured ? "captured request" : "acknowledged request";
  const range = node("p", times.length + " " + source + (times.length === 1 ? " timestamp" : " timestamps") +
    (captured ? " (UTC)." : " before PCAP reconciliation (UTC)."));
  replaceNetworkDetails(panel, [track, range, detail("Request timestamps", times.join("\n"))]);
}

function networkToolCard(tool, observation, attempt, final, isRunning) {
  const card = node("article");
  const row = final || observation?.row;
  const facts = row?.raw_output;
  const engine = controls[tool];
  const version = facts?.version || attempt?.version;
  const duration = observation?.elapsed_seconds;
  const exec = facts?.exit_code == null ? (facts?.collection || (attempt ? "incomplete" : "not-run"))
    : (facts.exit_code === 0 ? "exit 0" : "failed (exit " + facts.exit_code + ")");
  const state = !row && isRunning && attempt ? "Replay requested" : exec.replaceAll("-", " ");
  card.append(node("h3", engine), node("small", version || "Version unavailable"),
    node("strong", "Execution: " + state),
    node("p", "Replay evidence: " + (facts?.collection_valid ? "verified" : "unverified")),
    node("p", "HTTP visibility: " + (facts?.collection_valid && facts.expected_http != null
      ? facts.visible_http + "/" + facts.expected_http : "unverified")),
    node("p", "Security records: " + (facts?.collection_valid ? facts.raw_alerts + " logged, " + facts.attributed.length + " attributed" : "unverified")),
    node("p", "Policy applicability: " + ({configured: "reviewed", "not-configured": "not configured"}[facts?.capability] || "unverified")),
    node("strong", "Verdict: " + (row ? verdict(row.status) : "awaiting evidence")),
    node("small", typeof duration === "number" ? duration.toFixed(2) + " s replay attempt" : "Replay duration unavailable"));
  const evidence = [
    row?.notes, facts?.coverage_note,
    facts?.capture_sha256 && "Capture SHA-256 " + facts.capture_sha256,
    facts?.raw_capture_sha256 && "Original capture SHA-256 " + facts.raw_capture_sha256,
    facts?.configuration_sha256 && "Configuration SHA-256 " + facts.configuration_sha256,
    row?.evidence_path,
    ...Object.entries(observation?.excerpts || {}).map(([kind, value]) => kind + "\n" + value),
  ].filter(Boolean);
  if (evidence.length) card.append(detail(engine + " output and provenance", evidence.join("\n\n")));
  return card;
}

function replaceNetworkDetails(panel, nodes) {
  const open = new Set([...panel.querySelectorAll("details[open]")].map(item => item.dataset.label));
  const focused = panel.contains(document.activeElement) ? document.activeElement.closest("details")?.dataset.label : null;
  panel.replaceChildren(...nodes);
  for (const item of panel.querySelectorAll("details")) {
    item.open = open.has(item.dataset.label);
    if (focused === item.dataset.label) item.querySelector("summary").focus({preventScroll: true});
  }
}

function showNetwork(data) {
  const job = data.selected?.mode === networkMode ? data.selected : null;
  const events = networkEvents(data);
  const read = kind => events.filter(event => event.kind === kind).map(event => event.data);
  const recorded = read("topology").at(-1);
  const archived = networkMode === "network-archive";
  const distributed = networkMode === "network-live";
  const config = job?.settings || data.settings || {};
  const topology = recorded || (distributed ? {source: config.source, target: config.endpoint, port: config.port, interface: config.interface} : {});
  const activePhase = read("phase").at(-1);
  const waiting = job?.state === "waiting";
  const next = waiting ? read("next").at(-1) : null;
  const busy = job?.state === "running" || !data.modes && !!recorded && !read("run-ended").length;
  const activeSample = read("sample").at(-1) || (archived ? (read("phase").some(phase => phase.key === "control") ? "benign" : "beacon") : null);
  const samples = read("evidence");
  const picker = byId("network-sample");
  const manual = picker.value;
  const available = new Set(samples.map(item => item.sample));
  picker.replaceChildren(new Option("Follow current recording", ""));
  for (const sample of available) picker.add(new Option(sample === "beacon" ? "Labelled beacon" : sample.replaceAll("-", " "), sample));
  picker.value = available.has(manual) ? manual : "";
  byId("network-sample-label").hidden = !available.size;
  const sampleName = picker.value || activeSample;
  const sample = samples.findLast(item => item.sample === sampleName);
  const requests = [];
  let group = null;
  let captureState = null;
  for (const event of events) {
    if (event.kind === "sample") group = event.data;
    if (event.kind === "request" && group === sampleName) requests.push(event.data);
    if (event.kind === "capture" && group === sampleName) captureState = event.data;
  }
  const capturing = !archived && busy && sampleName === activeSample && !sample && captureState === "started";
  const ack = !archived && requests.at(-1);
  const address = archived ? "Saved loopback recording" : distributed ? topology.source || "Address unavailable" : "127.0.0.1";
  const target = archived ? "Saved HTTP listener" : distributed ? topology.target || "Address unavailable" : "127.0.0.1";
  const port = topology.port || (!archived && !distributed ? 8765 : null);
  const endpoint = (label, value) => {
    const item = node("div");
    item.className = "endpoint";
    item.append(node("strong", label), node("small", value));
    return item;
  };
  const arrow = node("div");
  arrow.className = "protocol";
  arrow.append(node("span", archived ? "Recorded HTTP" : "HTTP POST \u2192"));
  if (ack) arrow.append(node("span", "\u2190 HTTP " + ack.status));
  byId("topology").replaceChildren(
    endpoint(distributed ? "Ubuntu client" : "Local client", address), arrow,
    endpoint(distributed ? "Kali listener" : "Local listener", port ? target + ":" + port : target));
  byId("network-origin").textContent = archived ? "Archived evidence \u00b7 " + (sampleName === "benign" ? "Benign control" : "Labelled beacon") :
    (distributed ? "Two-host benign observation" : "Localhost benign observation") + (sampleName ? " \u00b7 " + sampleName.replaceAll("-", " ") : "");
  const iface = topology.interface ? " \u00b7 " + topology.interface : "";
  byId("capture-status").textContent = archived ? "Saved packet capture" : (capturing ? "Packet capture active" :
    sample?.pcap != null ? "Packet capture recorded" : "Packet capture awaiting evidence") + iface;
  const counts = [["HTTP acknowledgements", archived || !requests.length && !capturing ? "\u2014" : requests.length],
    ["Captured requests", sample?.pcap ?? "\u2014"], ["Listener CSV requests", sample?.listener ?? "\u2014"]];
  byId("network-counts").replaceChildren(...counts.map(([label, value]) => {
    const metric = node("p");
    metric.append(node("strong", value), document.createTextNode(label));
    return metric;
  }));
  byId("network-reconciliation").textContent = sample?.reconciliation === "matched" ? "Listener and capture counts agree." :
    sample?.reconciliation === "inconclusive" ? "Reconciliation inconclusive. " + (sample.issue || "Counts did not establish a match.") : "";
  requestTimeline(sample, requests);
  const timing = read("timing").filter(row => row.sample === sampleName);
  byId("network-timing").textContent = timing.length ? timing.map(row => {
    const f = row.raw_output || {};
    if (typeof f.relative_stdev !== "number") return "Timing comparator: " + verdict(row.status) + ". " + (row.notes || "");
    const outcome = sample?.label === "benign" ? {detected: "Flag on a benign workload", missed: "Expected benign negative"}[row.status] : null;
    return "Timing comparator: " + (outcome || verdict(row.status)) + ". " + f.check_ins + " requests, " +
      f.mean_seconds.toFixed(2) + " s mean gap, " + (100 * f.relative_stdev).toFixed(2) + "% relative variation (cutoff " +
      (100 * row.cutoff).toFixed(2) + "%).";
  }).join(" ") : "Timing comparison awaiting evidence.";

  const observations = read("tool");
  const attempts = read("tool-attempt");
  const matrix = read("matrix").at(-1);
  replaceNetworkDetails(byId("network-tools"), ["suricata", "zeek"].map(tool => networkToolCard(tool,
    observations.findLast(item => item.row.source === tool && item.row.raw_output.sample === sampleName),
    attempts.findLast(item => item.tool === tool && item.sample === sampleName),
    matrix?.find(item => item.source === tool && (item.raw_output.sample || item.raw_output.label) === sampleName), busy)));
  const activity = read("activity");
  byId("activity").textContent = next?.title || activity.at(-1) || activePhase?.title || "Waiting for observations.";
  byId("phase").textContent = next?.why || activePhase?.why || "";
  const latest = observations.filter(item => item.row.raw_output.sample === sampleName).map(item =>
    [item.at, controls[item.row.source], item.row.notes, item.excerpts?.diagnostics].filter(Boolean).join(" "));
  const notes = [...requests.slice(-2).map(row => row.timestamp + " \u00b7 HTTP " + row.status + " from " + row.target),
    sample?.diagnostics, ...latest, timing.length ? byId("network-timing").textContent : null, sample?.issue, job?.detail];
  const runner = job ? data.network_console?.trim() : "";
  byId("network-runner-output").textContent = runner || "No runner output available.";
  byId("network-console").textContent = notes.filter(Boolean).join("\n") ||
    (job?.state === "failed" && runner ? runner.split("\n").at(-1) : "No observations recorded for this selection.");
  updateNetworkElapsed();

  const evidence = [];
  if (matrix) evidence.push(comparison(matrix));
  if (sample?.csv) evidence.push(detail("Listener CSV", sample.csv));
  if (sample?.normalization) evidence.push(detail("Checksum reconciliation provenance", [
    sample.normalization.operation, "Original SHA-256 " + sample.normalization.raw_sha256,
    "Derived SHA-256 " + sample.normalization.derived_sha256,
  ].join("\n")));
  if (requests.length) evidence.push(detail("HTTP acknowledgements", requests.map(row =>
    row.timestamp + " " + row.source + " \u2192 " + row.target + " HTTP " + row.status).join("\n")));
  replaceNetworkDetails(byId("network-evidence"), evidence);
}

function finalized(job) {
  return job && ["completed", "inconclusive", "failed", "interrupted"].includes((job.observation || job).state)
    && !job.mode.endsWith("preflight");
}

function renderFindings(data) {
  const selector = byId("findings-run");
  const choices = (data.jobs || []).filter(finalized);
  const options = [new Option("Historical research archive", ""), ...choices.map(job =>
    new Option(modes[job.mode] + " · " + job.created.slice(0, 10) + " · " + (job.observation || job).state, job.id))];
  if (selector.options.length !== options.length ||
      options.some((option, index) => selector.options[index]?.text !== option.text || selector.options[index]?.value !== option.value)) {
    selector.replaceChildren(...options);
  }
  selector.value = choices.some(job => job.id === selection) ? selection : "";
  const job = data.selected;
  const metadata = byId("findings-metadata");
  const results = byId("current-results");
  const provenance = byId("findings-provenance");
  metadata.replaceChildren();
  results.replaceChildren();
  provenance.replaceChildren();
  if (!finalized(job) && !(!data.modes && data.events.length)) {
    byId("report-context").textContent = job || selection ? "A finished experiment is required for selected-run findings."
      : "Historical evidence is shown below. Choose a finished run to review its measurements or generate reports.";
    return;
  }
  const observation = job?.observation || job;
  const manifest = data.findings_manifest;
  const archived = job?.mode.endsWith("archive") || data.events.some(event => event.kind === "topology" && event.data.mode === "archived");
  const env = manifest?.environment;
  byId("report-context").textContent = !job ? "Evidence from the terminal observer." :
    modes[job.mode] + " · " + (observation.state === "inconclusive" ? "Execution ended with inconclusive evidence" :
      "Execution " + observation.state) + (observation.detail ? ". " + observation.detail : "");
  for (const [label, value] of [
    ["Evidence origin", archived ? "Archived inputs · offline replay" : "Fresh benign observation"],
    ["Source run", job?.id || manifest?.id || "Unrecorded"],
    ["Execution started", observation?.started || manifest?.started_at || "Unrecorded"],
    ["Replay or collection environment", env?.platform || [env?.system, env?.kernel].filter(Boolean).join(" ") || "Unrecorded"],
    ["Evidence completeness", manifest?.ended_at ? "Manifest finalized. See the collection and tool results below." :
      "No finalized evidence manifest available here"],
  ]) metadata.append(node("dt", label), node("dd", value));

  if (!job || job.mode.startsWith("network")) {
    const rows = data.events.findLast(event => event.kind === "matrix")?.data || [];
    const attempts = data.events.filter(event => event.kind === "tool").map(event => event.data);
    const values = (rows.length ? rows : attempts.map(attempt => attempt.row))
      .filter(row => ["suricata", "zeek"].includes(row.source)).map(row => {
        const f = row.raw_output;
        const attempt = attempts.find(item => item.row.source === row.source && item.row.raw_output.sample === f.sample &&
          item.row.raw_output.label === f.label);
        const duration = f.elapsed_seconds ?? attempt?.elapsed_seconds;
        const visible = f.collection_valid && f.expected_http != null ? f.visible_http + "/" + f.expected_http + " HTTP. " : "";
        return [controls[row.source], f.version || "Unrecorded", f.sample || f.label, (f.collection || "unrecorded") +
          (f.exit_code == null ? "" : " · exit " + f.exit_code) + (typeof duration === "number" ? " · " + duration.toFixed(2) + " s" : ""),
        f.collection_valid ? visible + f.raw_alerts + " logged · " + f.attributed.length + " attributed" : "Collection unverified",
        ({configured: "Reviewed", "not-configured": "Not configured"})[f.capability] || "Unverified", verdict(row.status), row.notes];
      });
    for (const name of ["Suricata", "Zeek"]) if (!values.some(row => row[0] === name)) {
      values.push([name, "Unrecorded", "No result supplied", "Unrecorded", "Unavailable", "Unverified", "Unavailable", "No tool record for this run."]);
    }
    results.append(table(["External control", "Version", "Recording", "Execution", "Observation", "Applicability", "Verdict", "Limitation"],
      values, "Selected network controls"));
    for (const {data: sample} of data.events.filter(event => event.kind === "evidence")) {
      results.append(node("p", sample.sample + ": " + (sample.listener ?? "unrecorded") + " CSV and " +
        (sample.pcap ?? "unrecorded") + " PCAP requests · " + sample.reconciliation + "."));
    }
    const timing = data.events.filter(event => event.kind === "timing");
    results.append(node("h3", "Timing comparator"), ...(timing.length ? timing.map(({data: row}) => {
      const f = row.raw_output;
      return node("p", row.sample + " · " + verdict(row.status) + ". " + (f ?
        f.check_ins + " requests, " + f.mean_seconds.toFixed(2) + " s mean gap. " : "") + (row.notes || ""));
    }) : [node("p", "No selected timing result supplied.")]));
  } else if (!archived) {
    const tracee = Object.entries(data.kernel || {}).find(([name]) => name.endsWith("/trial.json"))?.[1];
    const rows = kernelToolNames.map(name => {
      const raw = name === "Tracee" ? tracee : data.baseline_tools?.[name.toLowerCase()];
      const state = name !== "Tracee" ? raw?.status : raw?.status === "NOT RUN" ? "not run" :
        raw?.complete ? "closed" : raw?.started_at || raw?.reason ? "incomplete" : null;
      return [name, raw?.version || "Unrecorded", raw?.run_id || manifest?.id || job.id,
        (state || "No result supplied") + (typeof raw?.elapsed === "number" ? " · " + raw.elapsed + " s" : ""),
        (raw?.reason || "Unavailable") + (typeof raw?.indicators === "number" ? " Indicators: " + raw.indicators + "." : "") +
          (raw?.workload_pid && raw?.workload_line ? " Recorded workload PID " + raw.workload_pid + "." : ""),
        raw ? (name === "Tracee" ? "Benign events · signature coverage unverified" : "Benign host observation") : "Unverified",
        raw ? (name === "Tracee" ? raw.status : "NOT APPLICABLE") : "Unavailable"];
    });
    const lifecycle = data.kernel?.["lifecycle/status.json"];
    results.append(table(["External control", "Version", "Evidence run", "Execution", "Observation / limitation", "Applicability", "Verdict"],
      rows, "Selected kernel controls"), node("h3", "Custom eBPF cross-view collector"),
    node("p", lifecycle ? lifecycle.status + ". " + (lifecycle.reason || "") : "No current collector result supplied."),
    node("p", "A benign observation tests sensor or scanner operation. It does not establish detection of either rootkit technique."));
  } else {
    results.append(node("p", "This run replayed the historical evidence shown below. No fresh host scans were part of the replay."));
  }
  if (manifest?.path) {
    const link = node("a", "Selected source manifest and evidence hashes");
    link.href = evidenceURL(manifest.path);
    provenance.append(link);
    if (manifest.configuration && Object.keys(manifest.configuration).length)
      provenance.append(detail("Recorded analysis configuration", JSON.stringify(manifest.configuration, null, 2)));
    const stages = Object.entries(manifest.stages || {});
    if (stages.length) provenance.append(table(["Stage", "Status", "Detail"],
      stages.map(([name, stage]) => name === "network" && manifest.stages["network-controls"] && stage.status === "NOT RUN"
        ? ["Standalone timing input", stage.status, "The control comparison uses its own recordings."]
        : [name, stage.status, stage.detail]), "Selected evidence stages"));
  }
  provenance.append(node("p", "Use Lab Tools for raw records and the full artifact list."));
}

function showView(name) {
  for (const section of document.querySelectorAll("main > section")) section.hidden = section.id !== name;
  for (const button of document.querySelectorAll("header [data-view]")) {
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  document.querySelector("#" + name + " h1")?.focus({ preventScroll: true });
}

for (const button of document.querySelectorAll("[data-view]")) {
  button.addEventListener("click", () => showView(button.dataset.view));
}
function chooseNetwork(mode) {
  networkMode = mode;
  byId("network-sample").value = "";
  for (const button of document.querySelectorAll("[data-network]")) button.setAttribute("aria-pressed", button.dataset.network === mode);
  if (lastData) refreshGuide();
}
for (const button of document.querySelectorAll("[data-network]")) button.addEventListener("click", () => chooseNetwork(button.dataset.network));
for (const button of document.querySelectorAll("[data-technique]")) button.addEventListener("click", () => {
  technique = button.dataset.technique;
  for (const item of document.querySelectorAll("[data-technique]")) item.setAttribute("aria-pressed", item === button);
  renderKernel();
});
byId("kernel-source").addEventListener("change", () => renderKernel());

function explain(job, active) {
  if (!job) return active ? "Another experiment is active. Open it in Lab Tools or wait for it to finish." : "Ready to start.";
  const label = {
    created: "Ready to start.", running: "Running the selected experiment.",
    waiting: "Paused for the presenter.", stopping: "Stopping and saving available evidence.",
    completed: "Execution completed. Review the recorded observations.",
    failed: "Execution failed. Open the run diagnostics for the recorded error.",
    interrupted: "The run was stopped. Available evidence remains in Lab Tools.",
    inconclusive: "The evidence is inconclusive. Review the recorded limitations.",
  }[job.state] || job.state;
  return job.detail ? label + " " + job.detail : label;
}

function refreshGuide() {
  const data = lastData;
  showNetwork(data);
  const kernel = liveKernel(data.selected) ? data.selected : null;
  const network = data.selected?.mode === networkMode ? data.selected : null;
  renderKernel(data);
  byId("network-status").textContent = data.modes ? explain(network, data.active) :
    data.events.length ? "Observing the run started in the terminal." : "Waiting for the terminal runner.";
  for (const [scope, job] of [["kernel", kernel], ["network", network]]) {
    const active = !!job && data.active === job.id;
    const bar = document.querySelector('[data-guide="' + scope + '"]');
    bar.querySelector('[data-action="start"]').disabled = !!data.active || requestPending;
    bar.querySelector('[data-action="continue"]').disabled = !active || job.state !== "waiting" || requestPending;
    bar.querySelector('[data-action="stop"]').disabled = !active || !["running", "waiting"].includes(job.state) || requestPending;
    if (scope === "kernel") bar.querySelector('[data-action="continue"]').hidden = !active || job.state !== "waiting";
    if (scope === "network") {
      bar.querySelector('[data-action="start"]').hidden = active;
      bar.querySelector('[data-action="continue"]').hidden = !active || job.state !== "waiting";
      bar.querySelector('[data-action="stop"]').hidden = !active;
    }
  }
  renderFindings(data);
}

let previous = "";
let initialised = false;
let model;
let selection = "";
let managedStarted = false;
const modes = {
  "network-preflight": "Network tool readiness", "network-archive": "Archived network validation",
  "network-live": "Two-VM benign network run", "network-localhost": "Localhost benign network run", "kernel-preflight": "Kernel tool readiness",
  "kernel-archive": "Archived kernel evidence and reports", "kernel-observe": "Benign kernel observation",
  "kernel-baseline": "Benign observation with full defensive scans",
};
const fields = {
  source: "Ubuntu IP", endpoint: "Benign listener IP", interface: "Capture interface", subnet: "Host-only subnet",
  port: "Listener port", evidence_dir: "Evidence subdirectory", suricata_config: "Suricata configuration",
  suricata_rules: "Suricata rules", review: "Reviewed profile file", tracee: "Tracee mode",
  normalize: "Verify a checksum-corrected replay copy",
};

function evidenceURL(name) {
  return "/evidence?" + new URLSearchParams({ id: selection, name });
}

function renderManager(data) {
  model = data;
  byId("baseline-choice").hidden = !data.kernel_helper_configured;
  if (!managedStarted) {
    managedStarted = true;
    byId("kernel-source").querySelector('[value="live"]').disabled = false;
    for (const item of document.querySelectorAll(".manager-only")) item.hidden = false;
    for (const key of data.modes) byId("mode").append(new Option(modes[key], key));
    for (const [key, value] of Object.entries(data.settings)) {
      const label = node("label", fields[key]);
      let input = node("input");
      if (key === "tracee") {
        input = node("select");
        for (const option of ["", "out-of-box", "tuned"]) input.append(new Option(option || "Disabled", option));
      } else if (key === "normalize") {
        input.type = "checkbox";
        input.checked = value;
      } else if (key === "port") {
        input.type = "number";
        input.min = 1024;
        input.max = 65535;
      }
      input.name = key;
      if (key !== "normalize") input.value = value;
      label.append(input);
      byId("setting-fields").append(label);
    }
  }
  const config = data.settings;
  byId("lab-summary").textContent = `Ubuntu ${config.source} through ${config.interface} → listener ${config.endpoint}:${config.port}`;
  const readiness = Object.entries(data.readiness);
  const readinessBox = byId("readiness");
  readinessBox.replaceChildren();
  for (const [mode, result] of readiness) {
    readinessBox.append(node("p", `${modes[mode]} · Execution ${result.execution} · ${result.summary}`));
    for (const [name, check] of Object.entries(result.checks)) {
      readinessBox.append(node("p", `${name} · ${check.status}${check.reason ? " · " + check.reason : ""}`));
    }
  }
  if (!readiness.length) readinessBox.textContent = "No readiness results match the current lab settings.";
  const history = byId("history");
  history.replaceChildren(new Option("Select a run", ""));
  for (const job of data.jobs) history.append(new Option(`${modes[job.mode]} · ${job.created.slice(0, 19)} UTC · ${job.state}`, job.id));
  history.value = selection;
  const job = data.selected;
  const active = data.active === selection && !!job;
  const artifacts = data.artifacts || [];
  byId("job-status").textContent = job
    ? `${modes[job.mode]} · Execution ${job.state === "inconclusive" ? "completed · Evidence inconclusive" : job.state}${job.detail ? " · " + job.detail : ""}${job.exit == null ? "" : " · exit " + job.exit}`
    : data.active ? "An experiment is running. Select it from history." : "No run selected.";
  byId("overview").querySelector('[data-action="start"]').disabled = !!data.active || job?.state !== "created";
  byId("overview").querySelector('[data-action="continue"]').disabled = !active || job.state !== "waiting";
  byId("overview").querySelector('[data-action="stop"]').disabled = !active || !["running", "waiting"].includes(job.state);
  document.querySelector('[data-action="report"]').disabled = !!data.active || !finalized(job) || !data.findings_manifest?.ended_at
    || artifacts.some(name => name.startsWith("report/") || name.startsWith("output/reports/"));
  const links = node("ul");
  links.className = "compact-links";
  for (const name of artifacts) {
    const item = node("li");
    const link = node("a", name);
    link.href = evidenceURL(name);
    link.target = "_blank";
    link.rel = "noopener";
    item.append(link);
    links.append(item);
  }
  byId("managed-evidence").replaceChildren(artifacts.length ? links : node("p", "No evidence files for this selection."));
  const kernel = byId("kernel-run");
  const open = [...kernel.querySelectorAll("details[open]")].map(item => item.dataset.label);
  kernel.replaceChildren();
  if (data.kernel && Object.keys(data.kernel).length) {
    kernel.append(node("h3", "Selected kernel run"));
    for (const [name, record] of Object.entries(data.kernel)) {
      const item = detail(name, JSON.stringify(record, null, 2));
      item.open = open.includes(name);
      kernel.append(item);
    }
  }
  for (const folder of ["report/reports/", "output/reports/"]) {
    if (folder === "report/reports/" && job?.activity === "report" && job.state !== "completed") continue;
    const documents = artifacts.filter(name => name.startsWith(folder) && name.endsWith(".docx"));
    if (documents.length === 4) return documents;
  }
  return [];
}

async function sendAction(action, values) {
  const response = await fetch("/action", {
    method: "POST", headers: {"Content-Type": "application/json", "X-Lab-Token": model.token},
    body: JSON.stringify({action, ...values}),
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error);
  if (body.id && body.id !== selection) selectRun(body.id);
  return body;
}
async function action(action, values, messageId = "action-message") {
  const message = byId(messageId);
  message.textContent = "Submitting…";
  try {
    await sendAction(action, values);
    message.textContent = action === "settings" ? "Settings saved for new experiments." : "Action accepted.";
  } catch (error) {
    message.textContent = error.message;
  }
}
function selectRun(id) {
  selection = id;
  byId("network-sample").value = "";
  previous = "";
  if (lastData) {
    lastData = {...lastData, selected: undefined, events: [], kernel: undefined, tracee_progress: undefined, kernel_console: undefined, baseline_tools: undefined};
    refreshGuide();
  }
  for (const key of ["network-evidence", "current-results", "kernel-run", "managed-evidence", "downloads"]) {
    byId(key).replaceChildren();
  }
  byId("job-status").textContent = "Loading selected run.";
  byId("activity").textContent = "Loading selected run.";
  for (const button of document.querySelectorAll("[data-action]")) button.disabled = true;
}
byId("findings-run").addEventListener("change", event => selectRun(event.target.value));
byId("new-run").addEventListener("submit", event => {
  event.preventDefault();
  action("create", { mode: byId("mode").value });
});
byId("history").addEventListener("change", event => {
  const job = model?.jobs.find(item => item.id === event.target.value);
  selectRun(event.target.value);
  if (job?.mode.startsWith("network") && !job.mode.endsWith("preflight")) {
    chooseNetwork(job.mode);
    showView("network");
  }
  if (job?.mode.startsWith("kernel") && !job.mode.endsWith("preflight")) {
    byId("kernel-source").value = liveKernel(job) ? "live" : "archive";
    renderKernel();
    showView("rootkit");
  }
});
for (const button of document.querySelectorAll("[data-action]")) {
  button.addEventListener("click", async () => {
    const scope = button.closest("[data-guide]")?.dataset.guide;
    const command = button.dataset.action;
    if (!scope) {
      await action(command, {id: selection}, command === "report" ? "report-message" : "action-message");
      return;
    }
    if (requestPending) return;
    requestPending = true;
    refreshGuide();
    const message = byId(scope + "-message");
    message.textContent = command === "start" ? "Preparing the run…" : "Sending the request…";
    try {
      if (command === "start") {
        const mode = scope === "kernel" ? (byId("include-baseline").checked ? "kernel-baseline" : "kernel-observe") : networkMode;
        const existing = model.selected;
        const id = existing?.id === selection && existing.mode === mode && existing.state === "created"
          ? existing.id : (await sendAction("create", {mode})).id;
        await sendAction("start", {id});
      } else await sendAction(command, {id: selection});
      message.textContent = "";
    } catch (error) {
      message.textContent = error.message;
    } finally {
      requestPending = false;
      previous = "";
    }
  });
}
byId("lab-settings").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.target;
  const values = Object.fromEntries(new FormData(form));
  values.port = Number(values.port);
  values.normalize = form.elements.normalize.checked;
  action("settings", { settings: values }, "setting-message");
});

async function poll() {
  try {
    const selected = selection;
    const response = await fetch("/state" + (selected ? "?" + new URLSearchParams({ id: selected }) : ""));
    if (!response.ok) throw new Error(response.status);
    const payload = await response.text();
    byId("connection").textContent = "";
    if (selected === selection && payload !== previous) {
      const data = JSON.parse(payload);
      if (!initialised) {
        renderArchive(data.archive);
        initialised = true;
      }
      lastData = data;
      if (!data.modes) {
        const recordedMode = data.events.find(event => event.kind === "topology")?.data.mode;
        const mode = {archived: "network-archive", distributed: "network-live", live: "network-localhost"}[recordedMode];
        if (mode && mode !== networkMode) chooseNetwork(mode);
      }
      refreshGuide();
      const reports = data.modes ? renderManager(data) : data.reports;
      const downloads = byId("downloads");
      downloads.replaceChildren(node("h3", "Word reports"));
      if (data.selected?.activity === "report") {
        downloads.append(node("p", "Report generation " + data.selected.state +
          (data.selected.detail ? ". " + data.selected.detail : ".")));
      }
      if (!reports.length) downloads.append(node("p", "No reports have been generated for this run."));
      else for (const name of reports) {
        const link = node("a", name);
        link.href = data.modes ? evidenceURL(name) : `/reports/${name}`;
        const item = node("p");
        item.append(link);
        downloads.append(item);
      }
      previous = payload;
    }
  } catch {
    byId("connection").textContent = "Observer unavailable. Waiting to reconnect.";
    for (const button of document.querySelectorAll("[data-action]")) button.disabled = true;
    previous = "";
  }
  setTimeout(poll, 800);
}
poll();
byId("network-sample").addEventListener("change", () => { if (lastData) showNetwork(lastData); });
setInterval(updateNetworkElapsed, 1000);
