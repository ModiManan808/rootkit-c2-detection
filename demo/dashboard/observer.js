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

function renderArchive(archive) {
  const section = byId("rootkit-evidence");
  section.append(table(["Technique", "Evidence", "Verdict"], archivedRows(archive.rootkit), "Archived rootkit findings"));
  for (const [stage, lines] of Object.entries(archive.stages)) {
    section.append(detail(stage, lines.join("\n") || "No matching excerpt in the saved transcript."));
  }
  for (const finding of archive.rootkit) section.append(detail(`${finding.technique_name} · eBPF and baseline tools`, finding.notes));
  for (const [filename, text] of Object.entries(archive.logs)) section.append(detail(`${filename} · archived excerpt`, text));
  byId("results").append(table(["Technique", "Evidence", "Verdict"], archivedRows([...archive.rootkit, archive.beacon]),
    "Combined archived results"), detail("Archived HTTP timing findings", archive.beacon.notes));
}

function showNetwork(events) {
  const read = kind => events.filter(event => event.kind === kind).map(event => event.data);
  const topology = read("topology").at(-1);
  const endpoints = byId("topology");
  endpoints.replaceChildren();
  if (topology) {
    const from = node("span", topology.source ? `Ubuntu · ${topology.source} · ${topology.interface}` : "Local client");
    const arrow = node("span", "→ HTTP →");
    arrow.className = "arrow";
    const to = node("span", topology.target ? `Kali · ${topology.target}:${topology.port ?? 8765}` : "Local listener · 127.0.0.1:8765");
    endpoints.append(from, arrow, to);
  }
  const label = read("activity").at(-1) || "Waiting for a demo run.";
  if (byId("activity").textContent !== label) byId("activity").textContent = label;
  const phase = read("phase").at(-1);
  byId("phase").textContent = phase ? `${phase.title}. ${phase.why}` : "";

  const area = byId("network-evidence");
  const focused = area.contains(document.activeElement) ? document.activeElement.closest("details")?.dataset.label : null;
  const expanded = new Set([...area.querySelectorAll("details[open]")].map(item => item.dataset.label));
  const fragment = document.createDocumentFragment();
  const samples = read("evidence");
  const requests = read("request");
  const lastSample = events.findLastIndex(event => event.kind === "sample");
  const currentRequests = lastSample < 0 ? requests : events.slice(lastSample).filter(event => event.kind === "request").map(event => event.data);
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
  const tools = read("tool");
  const matrix = read("matrix").at(-1) || tools.map(item => item.row);
  if (matrix.length) fragment.append(node("h3", "Control comparison"), comparison(matrix));
  const currentResults = byId("current-results");
  currentResults.replaceChildren();
  if (matrix.length) currentResults.replaceChildren(node("h3", "Presented network results"), comparison(matrix));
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

for (const button of document.querySelectorAll("nav button")) {
  button.addEventListener("click", () => {
    for (const candidate of document.querySelectorAll("nav button")) {
      candidate.setAttribute("aria-pressed", candidate === button);
      byId(candidate.getAttribute("aria-controls")).hidden = candidate !== button;
    }
  });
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
    document.querySelector('[aria-controls="overview"]').click();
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
  byId("readiness").textContent = readiness.length ? readiness.flatMap(([mode, tools]) =>
    Object.entries(tools).filter(([name]) => name !== "preflight").map(([name, state]) => `${name}: ${state}`)).join(" · ")
    : "No readiness results match the current lab settings.";
  const history = byId("history");
  history.replaceChildren(new Option("Select a run", ""));
  for (const job of data.jobs) history.append(new Option(`${modes[job.mode]} · ${job.created.slice(0, 19)} UTC · ${job.state}`, job.id));
  history.value = selection;
  const job = data.selected;
  const active = data.active === selection && !!job;
  const artifacts = data.artifacts || [];
  byId("job-status").textContent = job
    ? `${modes[job.mode]} · ${job.state}${job.detail ? " · " + job.detail : ""}${job.exit == null ? "" : " · exit " + job.exit}`
    : data.active ? "An experiment is running. Select it from history." : "No run selected.";
  document.querySelector('[data-action="start"]').disabled = !!data.active || job?.state !== "created";
  document.querySelector('[data-action="continue"]').disabled = !active || job.state !== "waiting";
  document.querySelector('[data-action="stop"]').disabled = !active || !["running", "waiting"].includes(job.state);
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

async function action(action, values, messageId = "action-message") {
  const message = byId(messageId);
  message.textContent = "Submitting…";
  try {
    const response = await fetch("/action", {
      method: "POST", headers: { "Content-Type": "application/json", "X-Lab-Token": model.token },
      body: JSON.stringify({ action, ...values }),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error);
    if (body.id && body.id !== selection) selectRun(body.id);
    message.textContent = action === "settings" ? "Settings saved for new experiments." : "Action accepted.";
  } catch (error) {
    message.textContent = error.message;
  }
}
function selectRun(id) {
  selection = id;
  previous = "";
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
  selectRun(event.target.value);
});
for (const button of document.querySelectorAll("[data-action]")) {
  button.addEventListener("click", () => action(button.dataset.action, { id: selection },
    button.dataset.action === "report" ? "report-message" : "action-message"));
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
      showNetwork(data.events);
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
  }
  setTimeout(poll, 800);
}
poll();
