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
    const to = node("span", topology.target ? `Kali · ${topology.target}:8765` : "Local listener · 127.0.0.1:8765");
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
async function poll() {
  try {
    const response = await fetch("/state");
    if (!response.ok) throw new Error(response.status);
    const payload = await response.text();
    byId("connection").textContent = "";
    if (payload !== previous) {
      const data = JSON.parse(payload);
      if (!initialised) {
        renderArchive(data.archive);
        initialised = true;
      }
      showNetwork(data.events);
      const downloads = byId("downloads");
      downloads.replaceChildren(node("h3", "Word reports"));
      if (!data.reports.length) downloads.append(node("p", "No reports have been generated for this run."));
      else for (const name of data.reports) {
        const link = node("a", name);
        link.href = `/reports/${name}`;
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
