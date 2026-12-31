// Small helpers shared by every page.
//
// Domain names, server names and file names all come from traffic, and attackers choose
// what goes on the wire. So this console never builds HTML from strings: `h` creates
// elements and puts every value in as text. There is nothing to escape and nothing to forget.

export const $ = id => document.getElementById(id);

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat().filter(c => c != null && c !== false).map(c => c instanceof Node ? c : String(c)));
  return el;
}

export const fill = (el, ...children) => el.replaceChildren(...children.flat().filter(c => c != null && c !== false));

export async function api(url, options) {
  const r = await fetch(url, options);
  if (r.ok) return r.json();
  const body = await r.json().catch(() => ({}));
  throw new Error(typeof body.detail === "string" ? body.detail : `the server said ${r.status}`);
}

export const num = n => Number(n ?? 0).toLocaleString();
export const pct = x => x == null ? "n/a" : (x > 0 && x < 0.01 ? "<1%" : x < 1 && x > 0.99 ? ">99%" : Math.round(x * 100) + "%");
export function size(n) {
  if (n == null) return "?";
  for (const u of ["B", "kB", "MB", "GB"]) {
    if (Math.abs(n) < 1000 || u === "GB") return (u === "B" ? num(n) : n.toFixed(n < 10 ? 2 : 1)) + " " + u;
    n /= 1000;
  }
}
export const when = ts => new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });

// A bar from 0 to 1. The value is also in the text beside it, so it is hidden from readers.
export function bar(share, kind = "") {
  const inner = h("i");
  inner.style.inlineSize = Math.round(Math.max(0, Math.min(1, share || 0)) * 1000) / 10 + "%";
  return h("span", { class: "bar " + kind, "aria-hidden": "true" }, inner);
}
