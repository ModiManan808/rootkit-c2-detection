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

function archivedRows(data) {
  return data.map(finding => [finding.technique_name, "Archived", verdict(finding.overall_status)]);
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
let kernelStep = 0;
let networkMode = "network-live";
let lastData;
let lastAck = "";
let inspectedRun = "";
let requestPending = false;
let activeView = "home";

function renderArchive(archive) {
  archiveData = archive;
  const evidence = byId("rootkit-evidence");
  for (const finding of archive.rootkit) evidence.append(detail(finding.technique_name, finding.notes));
  for (const [filename, text] of Object.entries(archive.logs)) evidence.append(detail(filename, text));
  byId("results").append(table(["Technique", "Evidence", "Verdict"], archivedRows([...archive.rootkit, archive.beacon]),
    "Combined archived results"), detail("Archived HTTP timing findings", archive.beacon.notes));
  showKernelStory();
}

function evidenceColumn(title, lines, missing) {
  const section = node("div");
  section.className = "evidence-column";
  section.append(node("h3", title));
  for (const line of lines.length ? lines : [missing]) section.append(node("p", line));
  return section;
}

function showKernelStory() {
  if (!archiveData) return;
  const steps = ["Before", "During", "After"];
  const guide = archiveData.walkthroughs?.[technique];
  if (!guide) return;
  const story = byId("kernel-story");
  const title = ["Establish the baseline", "Compare the two system views", "Review the recorded outcome"][kernelStep];
  const lead = [
    "Read the saved starting observation before comparing the two views.",
    "The ordinary listing and independent evidence describe the same recorded experiment.",
    "Cleanup is shared archive evidence. The verdict comes from the recorded tool findings.",
  ][kernelStep];
  story.replaceChildren(node("p", "Archived evidence · " + guide.finding.technique_name), node("h2", title), node("p", lead));
  const grid = node("div");
  grid.className = "evidence-grid";
  if (kernelStep === 0) {
    grid.append(evidenceColumn("Starting observation", guide.before, "No separate starting observation was recorded."),
      evidenceColumn("What to look for", ["The next step compares the listing with observations from eBPF and direct system access."], ""));
  } else if (kernelStep === 1) {
    grid.append(evidenceColumn("Conventional inventory", guide.conventional, "No conventional listing was provided."),
      evidenceColumn("Independent evidence", guide.independent, "No separately attributable observation was provided."));
  } else {
    const result = verdict(guide.finding.overall_status);
    const outcome = result === "PARTIAL" && guide.tools.some(line => line.startsWith("Related chkrootkit"))
      ? "A related warning was recorded without attribution to the hidden process."
      : result === "MISSED" ? "The archived comparison did not attribute a tool finding to this case." : null;
    grid.append(evidenceColumn("Defensive-tool findings", guide.tools, "No tool result was recorded for this experiment."),
      evidenceColumn("Archived verdict · " + result, [...(outcome ? [outcome] : []), ...guide.after], "No cleanup excerpt was recorded."));
  }
  story.append(grid);
  for (const item of document.querySelectorAll("[data-kernel-step]")) {
    if (Number(item.dataset.kernelStep) === kernelStep) item.setAttribute("aria-current", "step");
    else item.removeAttribute("aria-current");
  }
  const next = byId("kernel-next");
  next.hidden = kernelStep === 2;
  if (!next.hidden) next.textContent = "Continue to " + steps[kernelStep + 1].toLowerCase();
}

const timelineSteps = [
  ["collect", "Collect evidence"], ["reconcile", "Reconcile"], ["suricata", "Suricata"],
  ["zeek", "Zeek"], ["compare", "Compare"],
];

function showNetwork(data, selected) {
  const job = data.selected;
  const belongs = job?.mode === networkMode;
  const events = (!data.modes || belongs) ? data.events : [];
  const read = kind => events.filter(event => event.kind === kind).map(event => event.data);
  const recorded = read("topology").at(-1);
  const archived = (data.modes && networkMode === "network-archive") || recorded?.mode === "archived";
  const config = job?.settings || data.settings;
  const topology = recorded || (data.modes && !archived ? {
    source: config.source, target: config.endpoint, port: config.port, interface: config.interface,
  } : {});
  const currentPhase = read("phase").at(-1);
  const waiting = job?.state === "waiting" && belongs;
  const nextPhase = waiting ? read("next").at(-1) : null;
  const busy = belongs ? job.state === "running" : !data.modes;
  const capturing = !archived && busy && read("capture").at(-1) === "started";
  const sampleName = read("sample").at(-1) || (archived ? "beacon" : null);
  const samples = read("evidence");
  const sample = sampleName ? samples.findLast(item => item.sample === sampleName) : samples.at(-1);
  const requests = read("request");
  const lastSample = events.findLastIndex(event => event.kind === "sample");
  const currentRequests = lastSample < 0 ? requests : events.slice(lastSample).filter(event => event.kind === "request").map(event => event.data);
  const ack = !archived && currentRequests.at(-1);
  const ackKey = ack ? selected + "/" + ack.timestamp : "";
  const pulse = Boolean(capturing && ackKey && lastAck !== ackKey && inspectedRun === selected && activeView === "network");
  lastAck = ackKey;
  inspectedRun = selected;
  const endpoints = byId("topology");
  const first = topology.source ? ["Ubuntu", topology.source] : ["Loopback client", recorded || archived ? "127.0.0.1" : "Local capture"];
  const last = topology.target ? ["Benign listener", topology.target + ":" + (topology.port ?? 8765)] : ["Loopback listener", "127.0.0.1:8765"];
  const endpoint = ([name, address]) => {
    const item = node("div");
    item.className = "endpoint";
    item.append(node("strong", name), node("small", address));
    return item;
  };
  const arrow = node("div");
  arrow.className = "protocol" + (pulse ? " ack" : "");
  arrow.append(node("span", "HTTP POST →"), node("span", ack ? "← HTTP " + ack.status : "← Acknowledgement"));
  endpoints.replaceChildren(endpoint(first), arrow, endpoint(last));
  byId("network-origin").textContent = archived ? "Archived positive beacon · offline replay" :
    sampleName ? "Live benign run · " + sampleName.replaceAll("-", " ") :
    recorded || belongs ? "Live benign run" : "Configured benign lab";
  byId("capture-status").textContent = archived ? "Saved loopback capture · offline analysis" :
    capturing ? "Capturing on " + (topology.interface || "the loopback interface") :
    sample ? "Capture available for evidence checks" : "Capture has not started.";
  const counts = [
    ["HTTP acknowledgements", archived || !requests.length && !capturing ? "—" : currentRequests.length],
    ["Listener CSV", sample?.listener ?? "—"], ["Captured requests", sample?.pcap ?? "—"],
  ];
  const counters = byId("network-counts");
  counters.replaceChildren();
  for (const [label, value] of counts) {
    const metric = node("p");
    metric.append(node("strong", value), document.createTextNode(label));
    counters.append(metric);
  }

  const activity = byId("activity");
  const phase = currentPhase || (belongs ? null : {title: archived ? "Replay the archived positive beacon" : "Run the benign HTTP workload"});
  const activityText = read("activity").at(-1);
  const headline = (belongs && ["failed", "interrupted"].includes(job.state) ? activityText : null)
    || (waiting ? nextPhase?.title : phase?.title) || activityText || "Waiting for observations";
  if (activity.textContent !== headline) activity.textContent = headline;
  byId("phase").textContent = waiting
    ? "Paused for the presenter. " + (nextPhase?.why || "Continue when you are ready for the next stage.")
    : phase?.why || (!belongs && "Start to follow the evidence step by step." || "");

  const timeline = byId("network-timeline");
  timeline.replaceChildren();
  const tools = read("tool");
  const matrix = read("matrix").at(-1);
  const currentKey = currentPhase?.key === "control" ? "collect" : currentPhase?.key;
  const reached = {
    collect: !!sample, reconcile: sample?.reconciliation,
    suricata: tools.some(item => item.row.source === "suricata" && item.row.raw_output.sample === sampleName),
    zeek: tools.some(item => item.row.source === "zeek" && item.row.raw_output.sample === sampleName), compare: !!matrix,
  };
  for (const [key, label] of timelineSteps) {
    const item = node("li", label);
    if (currentKey === key) item.setAttribute("aria-current", "step");
    if (reached[key]) item.classList.add("recorded");
    timeline.append(item);
  }
  const outcome = byId("network-checkpoints");
  outcome.replaceChildren();
  if (sample?.reconciliation) outcome.append(node("p", sample.reconciliation === "matched"
    ? "Listener and capture counts agree for " + sample.sample.replaceAll("-", " ") + "."
    : sample.issue || "Listener and capture evidence could not be reconciled."));
  const displayedRows = matrix || tools.filter(item => item.row.raw_output.sample === sampleName).map(item => item.row);
  if (displayedRows.length) {
    outcome.append(node("h2", matrix ? "Control comparison" : "Tool observations"), comparison(displayedRows));
    const reasons = node("ul");
    reasons.className = "verdict-reasons";
    for (const row of displayedRows) reasons.append(node("li", controls[row.source] + " · " + (row.raw_output.sample || row.raw_output.label) +
      " · " + verdict(row.status) + " · " + (row.notes || "See the recorded evidence.")));
    outcome.append(reasons);
  }

  const area = byId("network-evidence");
  const focused = area.contains(document.activeElement) ? document.activeElement.closest("details")?.dataset.label : null;
  const expanded = new Set([...area.querySelectorAll("details[open]")].map(item => item.dataset.label));
  const fragment = document.createDocumentFragment();
  if (requests.length) {
    fragment.append(node("h3", "Observed HTTP responses"));
    fragment.append(table(["Recorded time (UTC)", "Source", "Endpoint", "Status"],
      currentRequests.slice(-5).reverse().map(row => [row.timestamp, row.source, row.target, row.status]), "Recent HTTP responses"));
    fragment.append(detail("All observed HTTP responses", requests.map(row =>
      `${row.timestamp}  ${row.source} → ${row.target}  HTTP ${row.status}`).join("\n")));
  }
  for (const sample of samples) {
    fragment.append(node("h3", `${sample.origin} ${sample.label} · ${sample.sample.replaceAll("-", " ")}`));
    const counts = node("div");
    counts.className = "counts";
    for (const [key, label] of [["listener", "Listener requests"], ["pcap", "PCAP requests"]]) {
      const count = node("p");
      count.append(node("strong", sample[key] ?? "—"), document.createTextNode(label));
      counts.append(count);
    }
    fragment.append(counts);
    if (sample.issue) fragment.append(node("p", sample.issue));
    if (sample.csv) fragment.append(detail(`Listener CSV · ${sample.sample}`, sample.csv));
  }
  const currentResults = byId("current-results");
  currentResults.replaceChildren();
  const reportRows = (data.events || []).findLast(event => event.kind === "matrix")?.data;
  if (reportRows?.length) currentResults.replaceChildren(comparison(reportRows));
  for (const { row, excerpts } of tools) {
    const findings = Object.entries(row.raw_output.logged_signals || {}).map(([id, n]) => `${id} (${n})`);
    const raw = Object.entries(excerpts).map(([kind, value]) => `${kind}\n${value}`);
    fragment.append(detail(`${controls[row.source]} · ${row.raw_output.sample} · supporting evidence`,
      [row.notes, ...(findings.length ? [`Logged IDs: ${findings.join(", ")}`] : []), ...raw].join("\n\n")));
  }
  for (const row of read("timing")) {
    const variation = row.raw_output?.relative_stdev;
    const detailText = variation == null ? row.notes :
      `${(100 * variation).toFixed(2)}% interval variation, ${(100 * row.cutoff).toFixed(2)}% cutoff. ${row.notes}`;
    fragment.append(detail(`Timing · ${row.sample} · ${verdict(row.status)}`, detailText));
  }
  for (const item of fragment.querySelectorAll("details")) item.open = expanded.has(item.dataset.label);
  area.replaceChildren(fragment);
  if (focused) {
    [...area.querySelectorAll("details")].find(item => item.dataset.label === focused)
      ?.querySelector("summary").focus({ preventScroll: true });
  }
}

function showView(name) {
  activeView = name;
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
  for (const button of document.querySelectorAll("[data-network]")) button.setAttribute("aria-pressed", button.dataset.network === mode);
  if (lastData) refreshGuide();
}
function chooseKernel(mode) {
  byId("kernel-archive").hidden = mode !== "archive";
  byId("kernel-live").hidden = mode !== "live";
  for (const button of document.querySelectorAll("[data-kernel]")) button.setAttribute("aria-pressed", button.dataset.kernel === mode);
}
for (const button of document.querySelectorAll("[data-network]")) button.addEventListener("click", () => chooseNetwork(button.dataset.network));
for (const button of document.querySelectorAll("[data-kernel]")) button.addEventListener("click", () => chooseKernel(button.dataset.kernel));
for (const button of document.querySelectorAll("[data-technique]")) button.addEventListener("click", () => {
  technique = button.dataset.technique;
  kernelStep = 0;
  for (const item of document.querySelectorAll("[data-technique]")) item.setAttribute("aria-pressed", item === button);
  showKernelStory();
});
for (const button of document.querySelectorAll("[data-kernel-step]")) button.addEventListener("click", () => {
  kernelStep = Number(button.dataset.kernelStep);
  showKernelStory();
});
byId("kernel-next").addEventListener("click", () => {
  kernelStep++;
  showKernelStory();
  const heading = byId("kernel-story").querySelector("h2");
  heading.tabIndex = -1;
  heading.focus();
});

function explain(job, active) {
  if (!job) return active ? "Another experiment is active. Open it from Runs or wait for it to finish." : "Ready to start.";
  const label = {
    created: "Ready to start.", running: "Running the selected experiment.",
    waiting: "Paused for the presenter.", stopping: "Stopping and saving available evidence.",
    completed: "Execution completed. Review the recorded observations.",
    failed: "Execution failed. Open the run diagnostics for the recorded error.",
    interrupted: "The run was stopped. Available evidence remains in Runs.",
    inconclusive: "The evidence is inconclusive. Review the recorded limitations.",
  }[job.state] || job.state;
  return job.detail ? label + " " + job.detail : label;
}

function refreshGuide() {
  const data = lastData;
  showNetwork(data, selection);
  const kernel = data.selected?.mode === "kernel-observe" ? data.selected : null;
  const network = data.selected?.mode === networkMode ? data.selected : null;
  const status = data.kernel?.["lifecycle/status.json"];
  const stages = data.kernel?.["manifest.json"]?.stages;
  const blocked = status?.status === "not-run" || Object.values(stages || {}).some(item => item.status === "NOT RUN");
  byId("kernel-status").textContent = kernel && blocked ? "Blocked. " +
    (status?.reason || Object.values(stages || {}).find(item => item.status === "NOT RUN")?.detail || "A collector prerequisite was unavailable.")
    : explain(kernel, data.active);
  byId("network-status").textContent = data.modes ? explain(network, data.active) :
    data.events.length ? "Observing the run started in the terminal." : "Waiting for the terminal runner.";
  for (const [scope, job] of [["kernel", kernel], ["network", network]]) {
    const active = !!job && data.active === job.id;
    const bar = document.querySelector('[data-guide="' + scope + '"]');
    bar.querySelector('[data-action="start"]').disabled = !!data.active || requestPending;
    bar.querySelector('[data-action="continue"]').disabled = !active || job.state !== "waiting" || requestPending;
    bar.querySelector('[data-action="stop"]').disabled = !active || !["running", "waiting"].includes(job.state) || requestPending;
  }
  byId("report-context").textContent = data.selected ? modes[data.selected.mode] + " · " + data.selected.state : "Select a run in Runs to review its reports.";
}

let previous = "";
let initialised = false;
let model;
let selection = "";
let managedStarted = false;
const modes = {
  "network-preflight": "Network tool readiness", "network-archive": "Archived network validation",
  "network-live": "Two-VM benign network run", "kernel-preflight": "Kernel tool readiness",
  "kernel-archive": "Archived kernel evidence and reports", "kernel-observe": "Benign kernel observation",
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
  if (!managedStarted) {
    managedStarted = true;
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
  document.querySelector('[data-action="report"]').disabled = !!data.active
    || !["completed", "inconclusive"].includes(job?.state) || !artifacts.some(name => name.endsWith("/manifest.json"))
    || job?.mode.endsWith("preflight") || artifacts.some(name => name.startsWith("report/"));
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
  return artifacts.filter(name => name.endsWith(".docx"));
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
  previous = "";
  if (lastData) {
    lastData = {...lastData, selected: undefined, events: [], kernel: undefined};
    refreshGuide();
  }
  for (const key of ["network-evidence", "current-results", "kernel-run", "managed-evidence", "downloads"]) {
    byId(key).replaceChildren();
  }
  byId("job-status").textContent = "Loading selected run.";
  byId("activity").textContent = "Loading selected run.";
  for (const button of document.querySelectorAll("[data-action]")) button.disabled = true;
}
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
    chooseKernel(job.mode === "kernel-observe" ? "live" : "archive");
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
        const mode = scope === "kernel" ? "kernel-observe" : networkMode;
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
      if (!data.modes && data.events.some(event => event.kind === "topology" && event.data.mode === "archived")) {
        networkMode = "network-archive";
        for (const button of document.querySelectorAll("[data-network]")) button.setAttribute("aria-pressed", button.dataset.network === networkMode);
      }
      refreshGuide();
      const reports = data.modes ? renderManager(data) : data.reports;
      const downloads = byId("downloads");
      downloads.replaceChildren(node("h3", "Word reports"));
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
