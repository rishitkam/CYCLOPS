// The results page. Every number comes from /api/results, which reads what the evaluation
// scripts wrote. A section whose file is missing is left out, not filled in.
import { api, bar, fill, h, num, pct, size } from "./lib.js";

const cell = (label, cls, ...text) => h("td", { "data-label": label, class: cls }, ...text);
const long = s => s == null ? "never" : s < 120 ? `${Math.round(s)} s` : s < 7200 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
const under = x => `${Math.max(0.01, Math.ceil(x * 10000) / 100)}%`;
const share = x => `${(x * 100).toFixed(1)}%`;
const THREATS = { port_scan: "scan", dga_domain: "made-up domains", c2_beaconing: "calling home", udp_flood: "UDP flood", syn_flood: "SYN flood",
  icmp_flood: "ping flood", dns_tunnelling: "DNS tunnel", data_exfiltration: "data leaving", encrypted_c2: "hidden in TLS" };

function table(caption, heads, rows) {
  return h("div", { class: "table", tabindex: "0", role: "region", "aria-label": caption },
    h("table", {}, h("caption", {}, caption),
      h("thead", {}, h("tr", {}, heads.map((t, i) => h("th", { scope: "col", class: i && "n" }, t)))),
      h("tbody", {}, rows)));
}

function figures(d) {
  const { campus, families, rebuilt } = d;
  const tile = (value, label) => h("div", {}, h("strong", {}, value), h("span", {}, label));
  return h("div", { class: "figures" },
    campus && tile(num(campus.packets), `real packets from a working university, one direction only, over ${campus.hours} hours`),
    campus && tile(campus.others_loud_per_hour, "loud alarms an hour about machines nobody says are infected"),
    families && tile(`${families.sealed.noticed_at_all} of ${families.sealed.families}`, "malware families noticed that we never looked at"),
    rebuilt && tile(size(rebuilt.rebuilt_bytes), `worked out from the other side, hiding each in turn. The recording says ${size(rebuilt.real_bytes)}`));
}

function campus(c) {
  return h("section", {}, h("h2", {}, "A university, watched with one eye"),
    h("p", { class: "note" }, "CTU-13: real staff and students, with a few machines infected on purpose. Only what left the campus was kept. \"Untouched\" days were scored without ever being looked at."),
    table(`${c.days.length} days`, ["Malware", "Machines", "Watched", "Infected: loud", "First loud", "Everyone else: loud", "Everyone else: quiet"], c.days.map(x => h("tr", {},
      h("th", { scope: "row" }, x.family, h("div", { class: "why" }, `day ${x.scenario}, ${x.used}`)),
      cell("Machines", "n", num(x.machines)), cell("Watched", "n", `${x.hours.toFixed(1)} h`),
      cell("Infected: loud", "n", x.infected_loud || "missed", x.said.length ? h("div", { class: "why" }, x.said.map(t => THREATS[t] ?? t).join(", ")) : null),
      cell("First loud", "n", x.first_loud_s == null ? "" : long(x.first_loud_s)),
      cell("Everyone else: loud", "n", x.others_loud), cell("Everyone else: quiet", "n", num(x.others_quiet))))));
}

function families(f) {
  const line = (label, n, of) => h("div", { class: "line" }, h("div", { class: "pair" }, h("span", {}, label), h("span", {}, `${n} of ${of}`)), bar(n / of, "seen"));
  const half = (title, note, x) => h("div", {}, h("h3", {}, title), h("p", { class: "note" }, note),
    line("Noticed at all", x.noticed_at_all, x.families), line("Raised loudly", x.raised_loudly, x.families),
    h("p", { class: "why" }, `${x.clean_machines.captures} clean machines, ${num(x.clean_machines.hours)} hours: ${x.clean_machines.loud} loud alarms, ${x.clean_machines.quiet} quiet.`));
  return h("section", {}, h("h2", {}, `${f.open.families + f.sealed.families} malware families, half of them sealed`),
    h("p", { class: "note" }, `${num(f.captures)} recordings, one machine each, ${num(f.hours)} hours. A hash of each family's name decided which half we may study. The sealed half is only ever scored, so it is the number to believe. "Noticed" counts quiet notes too: enough for someone already looking, not enough to wake anyone up.`),
    h("div", { class: "two" }, half("Sealed", "Scored, never studied.", f.sealed), half("Open", "Studied, and used to improve the detectors.", f.open)));
}

function rebuilt(r) {
  return h("section", {}, h("h2", {}, "How well we fill in the hidden half"),
    h("p", { class: "note" }, `We hid each side of every TCP conversation in turn and worked it out from the other, in five-minute pieces. ${num(r.rebuilt)} of ${num(r.halves)} hidden sides could be worked out; the rest we leave blank. Each answer comes with a range that should hold ${pct(r.promised)} of the time, tested on days the ranges were not made from.`),
    table("Did the hidden side land inside the range we gave?", ["What they sent", "Hidden sides", "Inside the range", "Worst day"], r.sizes.map(x => h("tr", {},
      h("th", { scope: "row" }, x.size), cell("Hidden sides", "n", num(x.connections)),
      cell("Inside the range", "n", share(x.inside), bar(x.inside, "built")), cell("Worst day", "n", share(x.worst_day))))),
    h("p", { class: "note" }, `Half of all hidden sides above 10 kB are off by less than ${under(r.median_error["10kB+"])}. The total is ${share(Math.abs(r.total_error))} ${r.total_error > 0 ? "over" : "under"} the recording. Some come out high and some low, so the total looks better than any single one. The recorder also dropped packets that our numbers still count.`),
    r.sizes.some(x => x.worst_day < .8) && h("p", { class: "note" }, "The worst day has one cause. A machine outside was guessing remote desktop passwords all over the campus and hung up in the middle of every answer. The end of each answer was sent but never received, and we can only count what was received."));
}

function ranking(r) {
  const top = x => x < 0.001 ? "first" : share(x), cols = { seen_only: "Model, seen side only", model: "Model", unanswered: "Never answered", together: "Both, as shipped" };
  const fresh = r.average.untouched, days = [...r.days].sort((a, b) => (a.used !== "untouched") - (b.used !== "untouched") || a.scenario - b.scenario);
  const lab = r.lab_check;
  return h("section", {}, h("h2", {}, "Which machine to open first"),
    fresh && h("div", { class: "figures" }, h("div", {}, h("strong", {}, `top ${share(fresh.together)}`), h("span", {}, "of the list is where the infected machine lands, on campus days we had never opened"))),
    h("p", { class: "note" }, `Two things decide the order. One is a model trained on ${num(r.infected_windows)} five-minute windows from ${r.families} malware families, never on the family it is tested on. The other is plain: how many machines never answered. That one finds anything that scans or sends spam, and is useless against a machine that floods one victim. The untouched days all had scanners or spammers on them, so there the plain count alone would have done just as well. The numbers say how far down the list you read before the infected one.`),
    table("How far down the list the infected machine is", ["Malware", "Machines", ...Object.values(cols)], days.map(d => h("tr", {},
      h("th", { scope: "row" }, d.family, h("div", { class: "why" }, `day ${d.scenario}, ${d.used}`)), cell("Machines", "n", num(d.machines)),
      Object.entries(cols).map(([k, label]) => cell(label, "n", top(d[k])))))),
    h("p", { class: "note" }, "It is a reading order and not an alarm. At a false alarm rate anyone could live with, the model alone convicts nobody."),
    lab && h("p", { class: "note" }, `A number we could have shown you: put a machine from the malware archive next to a campus machine, and the model picks the infected one ${pct(lab.infected_lab_vs_campus)} of the time. But it picks a healthy lab machine ${pct(lab.clean_lab_vs_campus)} of the time too, so it is mostly recognising a lab. Sick against healthy inside the lab, it is right ${pct(lab.infected_lab_vs_clean_lab)} of the time. The bars above compare machines on one campus on one day.`));
}

function names(n) {
  return h("section", {}, h("h2", {}, "Browsing is not an infection"),
    h("p", { class: "note" }, "About one real name in a hundred looks machine-made. We used to call that an infection after a few hundred websites. Now a machine needs more odd names than luck would give it."),
    table("200 honest machines a row, visiting real sites we had not used before", ["Sites visited", "Loud", "Quiet", "Nothing said"], Object.entries(n.browsing).map(([k, v]) => h("tr", {},
      h("th", { scope: "row" }, num(k)), cell("Loud", "n", v.loud), cell("Quiet", "n", v.quiet), cell("Nothing said", "n", v.nothing)))),
    table("Infected machines from 25 families, hiding among 50 real sites", ["Made-up names asked for", "Loud", "Noticed at all", "Still weak on"], Object.entries(n.infected).map(([k, v]) => h("tr", {},
      h("th", { scope: "row" }, num(k)), cell("Loud", "n", pct(v.loud)), cell("Noticed at all", "n", pct(v.noticed)),
      cell("Still weak on", "n", v.weak.length > 4 ? `${v.weak.length} families` : v.weak.join(", ") || "none")))));
}

function price(rows) {
  return h("section", {}, h("h2", {}, "What it costs to stay quiet"),
    h("p", { class: "note" }, "Anyone can hide by going slowly. This is how slowly, found by turning each attack down until we said nothing."),
    table("The price of not being seen", ["To do this unseen", "It takes"], rows.map(x => h("tr", {}, h("th", { scope: "row" }, x.goal), cell("It takes", "n wrap", x.price)))));
}

const BLIND = [
  "Traffic that never crosses the tap. One infected machine attacking its neighbour is invisible to us.",
  "QUIC hides both the greeting and the acknowledgements, so the hidden half stays hidden. Timing and size still work.",
  "Malware that only talks to popular web services, a few times a day, looks like a person doing the same.",
  "Made-up domains built from dictionary words. With few names to go on they pass as real.",
  "The campus recordings are from 2011. The malware archive is newer, but most of it was run in a lab, one machine at a time.",
];

let done = false;
export async function showResults(out) {
  if (done) return;
  fill(out, h("p", { class: "quiet" }, "Loading"));
  try {
    const d = await api("/api/results");
    if (!Object.keys(d).length) return fill(out, h("p", { class: "empty" }, "No results on this machine. Run the scripts in eval/ to make them."));
    fill(out, figures(d), d.campus && campus(d.campus), d.families && families(d.families), d.rebuilt && rebuilt(d.rebuilt),
      d.ranking && ranking(d.ranking), d.names && names(d.names), d.price && price(d.price),
      h("section", {}, h("h2", {}, "Where it is blind"), h("ul", { class: "blind" }, BLIND.map(t => h("li", {}, t)))));
    done = true;
  } catch (e) {
    fill(out, h("p", { class: "off" }, `Could not load the results: ${e.message}`));
  }
}
