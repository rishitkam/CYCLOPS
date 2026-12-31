import { $, api, bar, fill, h, num, pct, when } from "./lib.js";
import { qr } from "./qr.js";
import { showEye } from "./cover.js";
import { showResults } from "./results.js";

const LOUD = ["critical", "high"];
const NAMES = {
  c2_beaconing: "Calling home", many_clocks: "Many clocks", encrypted_c2: "Hidden in TLS", dga_domain: "Made-up domains",
  dns_tunnelling: "DNS tunnel", port_scan: "Scan", data_exfiltration: "Data leaving", syn_flood: "SYN flood",
  udp_flood: "UDP flood", icmp_flood: "Ping flood", reflection_amplification: "Reflected flood", slowloris: "Slowloris",
  infected_host: "Acts infected",
};
const plain = key => NAMES[key] ?? key.replaceAll("_", " ");

// ---- pages ---------------------------------------------------------------------
const pages = [...document.querySelectorAll(".page")];
function route() {
  const id = pages.some(p => "#" + p.id === location.hash) ? location.hash.slice(1) : "watch";
  for (const p of pages) p.hidden = p.id !== id;
  for (const a of document.querySelectorAll("nav a"))
    a.hash === "#" + id ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  if (id === "proof") showProof();
  if (id === "results") showResults($("results-out"));
}
addEventListener("hashchange", () => { $("detail").close(); route(); scrollTo(0, 0); });

// ---- watch ---------------------------------------------------------------------
let live = null;

async function refresh() {
  let s, page;
  try {
    [s, page] = await Promise.all([api("/api/status"), api("/api/alerts?limit=200")]);
  } catch {
    return setLink("bad", "cannot reach the sensor");
  }
  live = s.live;
  const known = page.items.filter(a => a.expected), fresh = page.items.filter(a => !a.expected);
  const loud = fresh.filter(a => LOUD.includes(a.severity)), quiet = fresh.filter(a => !LOUD.includes(a.severity));
  const checked = s.detectors.some(d => d.windows_checked) || page.total;
  $("watch-title").textContent = !checked ? "Nothing checked yet"
    : loud.length ? `${loud.length} ${loud.length === 1 ? "thing needs" : "things need"} a look` : "Nothing urgent";
  if (s.stats.source !== "empty") {
    const what = s.stats.records ? `${num(s.stats.records)} flow records` : `${num(s.stats.packets)} packets`;
    $("watch-sub").textContent = `Latest: ${s.stats.source}, ${what} in ${num(s.stats.flows)} one-way flows.`
      + (s.home.length ? ` Home network ${s.home.join(", ")}.` : " Home network not set, so every address is judged.");
  }
  fill($("loud"), loud.length ? loud.map(row) : h("p", { class: "empty" }, checked ? "No high-confidence alerts." : "No alerts."));
  $("quiet-box").hidden = !quiet.length;
  $("quiet-count").textContent = `${quiet.length} quieter ${quiet.length === 1 ? "note" : "notes"}`;
  fill($("quiet"), quiet.map(row));
  $("known-box").hidden = !known.length;
  $("known-count").textContent = `${known.length} marked as expected`;
  fill($("known"), known.map(row));
  ranking(s.triage);
  fill($("coverage"), s.coverage.map(question));
  fill($("detectors"), s.detectors.map(d => h("li", {},
    h("div", { class: "pair" }, h("span", {}, d.name), h("span", {}, d.windows_checked ? `${num(d.alerts)} raised` : "has not run")),
    h("div", { class: "why" }, d.looks_for))));
  setLink();
}

// A ranking and not an alarm: it only says in which order to open the machines.
function ranking(t) {
  $("first-box").hidden = t.judged < 3;
  if (t.judged < 3) return;
  $("first-note").textContent = `Our ${num(t.judged)} machines with enough traffic to judge, by how infected they act. An order to work through, not an accusation: somebody is always first.`;
  fill($("first"), h("table", {},
    h("thead", {}, h("tr", {}, ["Machine", "What stands out", "Never answered it"].map((c, i) => h("th", { scope: "col", class: i === 2 && "n" }, c)))),
    h("tbody", {}, t.machines.slice(0, 5).map(m => h("tr", {},
      h("th", { scope: "row", class: "mono" }, `${m.place}. ${m.host}`),
      h("td", { "data-label": "What stands out" }, m.why.join(", ") || "nothing in particular"),
      h("td", { class: "n", "data-label": "Never answered it" }, m.unanswered == null ? "n/a" : `${num(Math.round(m.unanswered))} machines in 5 min`))))));
}

function setLink(kind, text) {
  const el = $("link");
  if (kind) { el.className = "link " + kind; el.textContent = text; return; }
  if (live?.running) { el.className = "link on"; el.textContent = `live: ${live.source}, ${num(live.packets || live.records)} so far`; }
  else if (live?.error) { el.className = "link bad"; el.textContent = `live source stopped: ${live.error}`; }
  else { el.className = "link on"; el.textContent = live ? "live source finished" : "connected, no live source"; }
}

function question(q) {
  const top = q.why_not[0];
  return h("li", {},
    h("div", { class: "pair" }, h("span", {}, q.question), h("span", {}, q.flows ? pct(q.answered_share) : "nothing to ask")),
    q.flows ? bar(q.answered_share) : null,
    top && h("div", { class: "why" }, `${pct(top.share)} not: ${top.reason}`));
}

function row(a) {
  return h("button", { class: "alert" + (LOUD.includes(a.severity) ? " loud" : ""), type: "button", onclick: () => open(a) },
    h("span", { class: "sure" }, pct(a.confidence)),
    h("span", { class: "what" }, a.title),
    h("span", { class: "kind" }, plain(a.threat)),
    h("span", { class: "from" }, a.expected ? `Expected here: ${a.expected.reason}` : `${when(a.ts)}, ${a.capture}`));
}

// ---- one alert -----------------------------------------------------------------
const show = v => Array.isArray(v) ? v.join(", ") : v === null ? "unknown" : typeof v === "object" ? JSON.stringify(v) : String(v);

function open(a) {
  const box = $("detail"), checks = h("div", { role: "status" });
  const points = Object.entries(a.contributions ?? {});
  const most = Math.max(...points.map(([, v]) => Math.abs(v)), 1e-9);
  fill(box,
    h("button", { class: "close", type: "button", onclick: () => box.close() }, "Close"),
    h("h2", { id: "detail-title" }, a.title),
    h("p", { class: "why" }, `${plain(a.threat)}, ${pct(a.confidence)} sure, rated ${a.severity}. ${when(a.ts)}, ${a.capture}`),
    points.length ? h("h3", {}, "What tipped it") : null,
    points.map(([k, v]) => h("div", {}, h("div", { class: "pair" }, h("span", {}, k.replaceAll("_", " ")), h("span", {}, v.toFixed(2))),
      bar(Math.abs(v) / most, "loud"))),
    h("h3", {}, "What we measured"),
    h("dl", {}, Object.entries(a.evidence).filter(([, v]) => v !== null && v !== "").flatMap(([k, v]) =>
      [h("dt", {}, k.replaceAll("_", " ")), h("dd", { class: "mono" }, show(v))])),
    h("h3", {}, "Is this record untouched?"),
    h("button", { type: "button", onclick: e => verify(a, checks, e.target) }, "Check it now"), checks,
    h("h3", {}, a.expected ? "Marked as expected" : "Is this normal here?"), expected(a, box));
  box.showModal();
}

// Telling the sensor what is normal is also what an intruder would do, so it needs a reason and is sealed.
function expected(a, box) {
  const out = h("output"), on = a.expected;
  return h("form", { class: "controls", onsubmit: async e => {
    e.preventDefault();
    const button = e.target.querySelector("button");
    button.disabled = true;
    try {
      await api(on ? `/api/rules/${encodeURIComponent(on.rule)}/drop` : `/api/alerts/${encodeURIComponent(a.id)}/expect`,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ reason: e.target.reason.value }) });
      box.close();
      refresh();
    } catch (err) {
      say(out, err.message, true);
      button.disabled = false;
    }
  } },
    h("p", { class: "note" }, on ? `Reason given: ${on.reason}` : "It will still be recorded, just not at the top. Anything more serious about the same addresses still comes through. Your reason is sealed in the ledger."),
    h("label", {}, on ? "Why it is not expected any more" : "Why it is expected", h("input", { name: "reason", required: true, minlength: 3, maxlength: 300, autocomplete: "off" })),
    h("button", { type: "submit" }, on ? "Watch it again" : "Mark as expected"), out);
}

const CHECKS = {
  contents_match: "The evidence reads exactly as it was sealed", alert_matches: "The alert on screen is the alert that was sealed",
  merkle_root: "It sits where the block says it does", chain_link: "Its block is still in order",
  signature: "The block carries this sensor's signature", whole_chain: "Every other block is intact too",
  history_kept: "The ledger on disk is the one this sensor wrote", exists: "The evidence is still there",
};

async function verify(a, out, button) {
  button.disabled = true;
  try {
    const r = await api(`/api/evidence/${encodeURIComponent(a.evidence_id)}/verify`);
    fill(out, h("p", { class: r.verified ? "good" : "off" }, r.verified ? "Untouched." : `Tampered with: ${r.problems.join("; ")}.`),
      h("ul", { class: "checks" }, Object.entries(r.checks).map(([k, ok]) => h("li", { class: ok ? null : "off" }, CHECKS[k] ?? k))));
  } catch (e) {
    fill(out, h("p", { class: "off" }, `Could not check: ${e.message}`));
  }
  button.disabled = false;
}

$("detail").addEventListener("click", e => { if (e.target === e.currentTarget) e.currentTarget.close(); });

// ---- proof ---------------------------------------------------------------------
async function showProof() {
  const [s, { audit } = {}] = await Promise.all([api("/api/status"), api("/api/ledger/headers")]).catch(() => []);
  if (!s) return fill($("proof-out"), h("p", { class: "off" }, "Cannot reach the sensor."));
  const url = `${location.origin}/proof.html#${s.ledger.head}`;
  const here = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  fill($("proof-out"), h("div", { class: "scan" },
    qr(url, "QR code holding the ledger fingerprint"),
    h("div", {},
      h("p", {}, `${num(s.ledger.blocks)} sealed ${s.ledger.blocks === 1 ? "block" : "blocks"}, signed by `, h("span", { class: "mono" }, s.ledger.sensor_id), "."),
      h("p", { class: audit.altered ? "off" : "good" }, audit.altered ? `Read again just now: ${num(audit.altered)} no longer fit, starting with ${audit.first}: ${audit.why}.`
        : `All ${num(audit.records)} sealed records were read again just now, and nothing has changed.`),
      h("p", { class: "mono" }, s.ledger.head),
      here && h("p", { class: "note" }, "This page is open on a local address, which a phone cannot reach. Start the console with --host 0.0.0.0 and open it by this machine's network address, then scan."),
      h("p", { class: "note" }, "Our page does the checking on your phone, so a determined liar could change the page as well. If that worries you, copy the fingerprint and check it with your own SHA-256 tool: the headers are at /api/ledger/headers."),
      h("a", { href: `proof.html#${s.ledger.head}` }, "Open the check on this device"))));
}

// ---- adding captures -------------------------------------------------------------
function say(out, text, bad) { out.textContent = text; out.className = bad ? "bad" : ""; }

$("add").addEventListener("submit", async e => {
  e.preventDefault();
  const form = e.target, out = $("add-status"), button = form.querySelector("button"), file = form.file.files[0], sample = form.sample.value;
  if (!file && !sample) return say(out, "Choose a capture first.", true);
  button.disabled = true;
  try {
    let job;
    if (file) {
      const body = new FormData();
      body.append("file", file);
      say(out, `Uploading ${file.name}`);
      job = await api("/api/pcap/upload", { method: "POST", body });
    } else job = await api(`/api/samples/${encodeURIComponent(sample)}/analyze`, { method: "POST" });
    for (;;) {
      const j = await api(`/api/jobs/${job.job_id}`);
      if (j.status === "failed") throw new Error(j.error);
      if (j.status === "completed") { say(out, `Done: ${num(j.result.flows)} flows, ${num(j.result.alerts)} alerts.`); break; }
      say(out, `Analysing, ${num(j.packets_processed)} packets so far`);
      await new Promise(r => setTimeout(r, 400));
    }
    form.reset();
    refresh();
  } catch (err) {
    say(out, err.message, true);
  }
  button.disabled = false;
});

api("/api/samples").then(({ samples }) => {
  if (!samples.length) return;
  for (const id of ["add", "cover"]) {
    fill($(id).sample, h("option", { value: "" }, "pick one"), samples.map(s => h("option", {}, s)));
    $(id + "-sample-label").hidden = false;
  }
}).catch(() => {});

// ---- live events -----------------------------------------------------------------
const EVENTS = {
  alerts_updated: m => `${m.count} new ${m.count === 1 ? "alert" : "alerts"} from ${m.capture}. ${m.top}`,
  job_queued: () => "Capture queued", job_completed: m => `Capture finished, ${m.alerts} alerts`,
  job_failed: m => `Capture failed: ${m.error}`, live_stopped: m => `Live source stopped: ${m.status}`,
};

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/live`);
  ws.onmessage = e => {
    const m = JSON.parse(e.data), text = EVENTS[m.type]?.(m);
    if (!text) return;
    $("feed").querySelector(".quiet")?.remove();
    $("feed").prepend(h("li", {}, h("time", {}, new Date().toLocaleTimeString()), h("span", {}, text)));
    while ($("feed").childElementCount > 60) $("feed").lastChild.remove();
    refresh();
  };
  ws.onclose = () => { setLink("bad", "connection lost, retrying"); setTimeout(connect, 2000); };
}

showEye($("cover"), $("eye-out"), $("cover-status"));
route();
refresh();
connect();
setInterval(() => { if (!document.hidden) refresh(); }, 5000);
