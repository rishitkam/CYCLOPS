// Cover one eye: ask for the rebuilt half, show it, and fetch the truth only on request.
import { api, fill, h, num, size } from "./lib.js";

const place = r => r.name ? `${r.name} (${r.dst})` : `${r.dst}:${r.dport}`;
const cell = (label, cls, ...text) => h("td", { "data-label": label, class: cls }, ...text);

function off(e) {
  if (e == null) return "";
  if (e === 0) return "exact";
  const p = Math.abs(e) * 100;
  return `${e > 0 ? "+" : "−"}${p < 0.01 ? "<0.01" : p.toFixed(p < 1 ? 2 : 1)}%`;
}

// Below a tenth of a percent wide, the range only repeats the number.
function range(r) {
  if (!r.range || r.range[1] - r.range[0] < r.rebuilt / 1000) return "";
  return h("div", { class: "why" }, `${size(r.range[0])} to ${size(r.range[1])}`);
}

function table(rows, truth) {
  const heads = ["Connection", "We saw sent", "Rebuilt reply", truth && "Real reply", truth && "Off by", "Round trip", truth && "Real round trip"].filter(Boolean);
  const ms = x => x == null ? "no" : `${x.toFixed(1)} ms`;
  return h("div", { class: "table", tabindex: "0", role: "region", "aria-label": "Connections" },
    h("table", {}, h("caption", {}, `The ${num(rows.length)} biggest connections`),
      h("thead", {}, h("tr", {}, heads.map((t, i) => h("th", { scope: "col", class: i ? "n" : null }, t)))),
      h("tbody", {}, rows.map(r => h("tr", {},
        h("th", { scope: "row" }, place(r)),
        cell("We saw sent", "n seen", size(r.sent)),
        cell("Rebuilt reply", "n built", r.rebuilt == null ? `can't tell: ${r.why_not}` : `${num(r.rebuilt)} B`, range(r)),
        truth && cell("Real reply", "n", `${num(r.real)} B`),
        truth && cell("Off by", "n " + (r.error == null ? "" : Math.abs(r.error) <= 0.01 ? "good" : "off"), off(r.error)),
        cell("Round trip", "n built", ms(r.rtt_ms)),
        truth && cell("Real round trip", "n", ms(r.real_rtt_ms)))))));
}

function threats(title, list) {
  return h("div", {}, h("h2", {}, title), list.length ? h("ul", { class: "plain" }, list.map(t => h("li", {}, t.title)))
    : h("p", { class: "quiet" }, "None found."));
}

export function showEye(form, out, status) {
  const say = (text, bad) => { status.textContent = text; status.className = bad ? "bad" : ""; };
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const file = form.file.files[0], button = form.querySelector("button");
    if (!file && !form.sample.value) return say("Choose a capture first.", true);
    const body = new FormData();
    if (file) body.append("file", file); else body.append("sample", form.sample.value);
    body.append("keep", form.keep.value);
    button.disabled = true;
    fill(out);
    say("Hiding half and rebuilding it");
    try {
      const r = await api("/api/eye", { method: "POST", body });
      say("");
      reveal(r);
    } catch (err) {
      say(err.message, true);
    }
    button.disabled = false;
  });

  function reveal(r) {
    const real = h("p", { class: "real" }), rows = h("div", {}, table(r.connections));
    const found = h("div", { class: "cols" }, threats("Threats found with one eye", r.threats));
    const button = h("button", { class: "main", type: "button" }, "Uncover the other eye");
    const summary = h("div", { role: "status" });
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const t = await api(`/api/eye/${r.id}/truth`);
        real.textContent = `They really sent ${num(t.real_bytes)} bytes.`;
        fill(rows, table(t.connections, true));
        fill(summary, h("p", {}, `${num(t.exact)} of ${num(t.judged)} connections exact to the byte. The total is off by ${pctOff(t.total_error)}.`,
          ` ${num(t.inside_range)} landed in the range we gave first. We promise 9 in 10.`,
          t.declined ? ` We declined to guess ${num(t.declined)}, because nothing in our half measured them.` : ""));
        found.append(threats("Threats found with both", t.threats_both_eyes));
        button.remove();
      } catch (err) {
        button.disabled = false;
        fill(summary, h("p", { class: "off" }, err.message));
      }
    });
    fill(out,
      h("div", { class: "halves" },
        h("div", {}, h("p", {}, "What we looked at"), h("strong", {}, `${num(r.packets_seen)} packets`)),
        h("div", {}, h("p", {}, `Hidden: ${num(r.packets_hidden)} packets. We say they carried`),
          h("strong", { class: "built" }, r.judged ? `${num(r.rebuilt_bytes)} bytes` : "can't tell"), real)),
      h("div", { class: "seal" }, button,
        h("p", {}, `This answer is already sealed as ${r.evidence_id}. Fingerprint `, h("span", { class: "mono" }, r.sealed_sha256))),
      summary, rows, found);
  }
}

const pctOff = e => e == null ? "an unknown amount" : e === 0 ? "nothing" : off(e).replace(/^[+−]/, "");
