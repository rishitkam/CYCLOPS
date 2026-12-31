// QR codes, versions 1 to 10, byte mode, error correction M. No library, because the
// console may run on a machine that has never seen the internet.

const EC = [, [10, 1], [16, 1], [26, 1], [18, 2], [24, 2], [16, 4], [18, 4], [22, 4], [22, 5], [26, 5]];

const EXP = [], LOG = [];
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x = (x << 1) ^ (x >> 7 ? 0x11d : 0); }
const mul = (a, b) => a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0;

function rawBits(v) {
  let n = (16 * v + 128) * v + 64;
  if (v >= 2) { const a = Math.floor(v / 7) + 2; n -= (25 * a - 10) * a - 55; }
  return v >= 7 ? n - 36 : n;
}

function remainder(data, degree) {
  let gen = [1];
  for (let i = 0; i < degree; i++) {
    const next = [...gen, 0];
    gen.forEach((g, j) => { next[j + 1] ^= mul(g, EXP[i]); });
    gen = next;
  }
  const out = [...data, ...Array(degree).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const lead = out[i];
    if (lead) gen.forEach((g, j) => { out[i + j] ^= mul(g, lead); });
  }
  return out.slice(data.length);
}

function codewords(bytes, v) {
  const [ecLen, blocks] = EC[v], total = rawBits(v) >> 3, room = total - ecLen * blocks;
  const bits = [];
  const put = (value, n) => { for (let i = n - 1; i >= 0; i--) bits.push(value >> i & 1); };
  put(4, 4); put(bytes.length, v < 10 ? 8 : 16);
  bytes.forEach(b => put(b, 8));
  put(0, Math.min(4, room * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let pad = 0xec; data.length < room; pad ^= 0xec ^ 0x11) data.push(pad);

  const short = Math.floor(room / blocks), long = room % blocks, parts = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const n = short + (i >= blocks - long ? 1 : 0), d = data.slice(at, at += n);
    parts.push({ d, e: remainder(d, ecLen) });
  }
  const out = [];
  for (let i = 0; i <= short; i++) for (const p of parts) if (i < p.d.length) out.push(p.d[i]);
  for (let i = 0; i < ecLen; i++) for (const p of parts) out.push(p.e[i]);
  return out;
}

const MASK = [(x, y) => (x + y) % 2, (x, y) => y % 2, x => x % 3, (x, y) => (x + y) % 3,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2, (x, y) => x * y % 2 + x * y % 3,
  (x, y) => (x * y % 2 + x * y % 3) % 2, (x, y) => ((x + y) % 2 + x * y % 3) % 2];

function bch(value, poly, n) {
  let r = value;
  const top = Math.floor(Math.log2(poly));
  for (let i = 0; i < n; i++) r = (r << 1) ^ ((r >> (top - 1)) & 1 ? poly : 0);
  return r & ((1 << n) - 1);
}

function draw(v, words, mask) {
  const n = v * 4 + 17, m = Array.from({ length: n }, () => Array(n).fill(0)), fixed = m.map(r => r.slice());
  const set = (x, y, on) => { m[y][x] = on ? 1 : 0; fixed[y][x] = 1; };
  for (let i = 0; i < n; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]])
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx, y = cy + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
      if (x >= 0 && x < n && y >= 0 && y < n) set(x, y, d !== 2 && d !== 4);
    }
  if (v >= 2) {
    const count = Math.floor(v / 7) + 2, step = Math.ceil((v * 4 + 4) / (count * 2 - 2)) * 2;
    const at = [6, ...Array.from({ length: count - 1 }, (_, i) => n - 7 - (count - 2 - i) * step)];
    at.forEach((x, i) => at.forEach((y, j) => {
      if ((!i && !j) || (!i && j === count - 1) || (i === count - 1 && !j)) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++)
        set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
  }
  const format = ((mask << 10) | bch(mask, 0x537, 10)) ^ 0x5412, f = i => format >> i & 1;     // level M is 00
  for (let i = 0; i <= 5; i++) set(8, i, f(i));
  set(8, 7, f(6)); set(8, 8, f(7)); set(7, 8, f(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, f(i));
  for (let i = 0; i < 8; i++) set(n - 1 - i, 8, f(i));
  for (let i = 8; i < 15; i++) set(8, n - 15 + i, f(i));
  set(8, n - 8, 1);
  if (v >= 7) {
    const info = (v << 12) | bch(v, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const a = n - 11 + i % 3, b = Math.floor(i / 3);
      set(a, b, info >> i & 1); set(b, a, info >> i & 1);
    }
  }
  let i = 0;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let k = 0; k < n; k++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = (right + 1) & 2 ? k : n - 1 - k;
      if (fixed[y][x]) continue;
      const bit = i < words.length * 8 ? words[i >> 3] >> (7 - (i & 7)) & 1 : 0;
      m[y][x] = bit ^ (MASK[mask](x, y) === 0 ? 1 : 0);
      i++;
    }
  }
  return m;
}

// Fewer long runs and solid squares: easier for a camera.
function ugliness(m) {
  const n = m.length;
  let bad = 0;
  for (const at of [(i, j) => m[i][j], (i, j) => m[j][i]])
    for (let i = 0; i < n; i++) for (let j = 1, run = 1; j <= n; j++) {
      if (j < n && at(i, j) === at(i, j - 1)) run++;
      else { if (run >= 5) bad += run - 2; run = 1; }
    }
  for (let y = 1; y < n; y++) for (let x = 1; x < n; x++)
    if (m[y][x] === m[y - 1][x] && m[y][x] === m[y][x - 1] && m[y][x] === m[y - 1][x - 1]) bad += 3;
  return bad;
}

export function matrix(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const v = EC.findIndex((e, i) => i && (rawBits(i) >> 3) - e[0] * e[1] >= bytes.length + (i < 10 ? 2 : 3));
  if (v < 1) throw new Error("too long for a QR code");
  const words = codewords(bytes, v);
  return MASK.map((_, k) => draw(v, words, k)).reduce((a, b) => ugliness(b) < ugliness(a) ? b : a);
}

export function qr(text, label) {
  const m = matrix(text), n = m.length + 8, ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  svg.setAttribute("viewBox", `0 0 ${n} ${n}`);
  svg.setAttribute("class", "qr");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  path.setAttribute("d", m.flatMap((row, y) => row.map((on, x) => on ? `M${x + 4} ${y + 4}h1v1h-1z` : "")).join(""));
  svg.append(path);
  return svg;
}
