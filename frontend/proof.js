// Runs on the visitor's phone. It remembers the fingerprint it was shown, and later
// recomputes the sensor's whole ledger from raw text to see if that moment still exists.
import { $, api, fill, h, num, when } from "./lib.js";
import { checkChain } from "./sha256.js";

const KEY = "cyclops-proof";
const load = () => { try { return JSON.parse(localStorage.getItem(KEY)) ?? []; } catch { return []; } };
let kept = load();

const scanned = location.hash.slice(1);
if (/^[0-9a-f]{64}$/.test(scanned) && !kept.some(k => k.head === scanned)) {
  kept = [...kept, { head: scanned, at: Date.now() / 1000 }].slice(-50);
  try { localStorage.setItem(KEY, JSON.stringify(kept)); } catch { /* private window: keep it for this visit */ }
}
if (kept.length) {
  const last = kept.at(-1);
  fill($("kept"), `This device has kept ${kept.length === 1 ? "a fingerprint" : `${kept.length} fingerprints`} since ${when(kept[0].at)}. Latest: `,
    h("span", { class: "mono" }, last.head));
}

function verdict(good, title, text) {
  fill($("out"), h("div", { class: "verdict " + (good ? "good" : "off") }, h("h2", {}, title), h("p", {}, text)));
}

$("check").addEventListener("click", async e => {
  e.target.disabled = true;
  try {
    const { headers, audit } = await api("/api/ledger/headers");
    const { hashes, broken } = checkChain(headers);
    const lost = kept.filter(k => !hashes.includes(k.head));
    if (broken >= 0) verdict(false, "The record was altered", `Block ${broken} does not follow from the one before it.`);
    else if (lost.length) verdict(false, "History was rewritten", `The record hangs together, but it is not the one this device saw on ${when(lost[0].at)}.`);
    else if (audit.altered) verdict(false, "Something was edited", `The sensor read all ${num(audit.records)} sealed records again. ${num(audit.altered)} no longer fit, starting with ${audit.first}: ${audit.why}.`);
    else if (!kept.length) verdict(true, "The record is consistent", `All ${num(headers.length)} blocks follow from each other. Scan the code to be able to prove more next time.`);
    else {
      const since = headers.length - 1 - hashes.indexOf(kept.at(-1).head);
      verdict(true, "Nothing you saw has changed", `This phone recomputed all ${num(headers.length)} blocks itself. ${since ? `${num(since)} added since your scan, none altered.` : "Nothing has been added since your scan."} The sensor read all ${num(audit.records)} records behind them again, and they match.`);
    }
  } catch (err) {
    verdict(false, "Could not check", err.message);
  }
  e.target.disabled = false;
});
