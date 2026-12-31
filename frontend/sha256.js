// SHA-256 in plain JavaScript. The browser's own version only works over HTTPS, and a
// sensor in a locked room usually has no certificate a judge's phone would trust.

const K = [], H0 = [];
for (let n = 2; K.length < 64; n++) {
  let prime = true;
  for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
  if (!prime) continue;
  const frac = x => ((x - Math.floor(x)) * 2 ** 32) >>> 0;
  if (H0.length < 8) H0.push(frac(Math.sqrt(n)));
  K.push(frac(Math.cbrt(n)));
}

const rotr = (x, n) => (x >>> n) | (x << (32 - n));
export const utf8 = s => new TextEncoder().encode(s);
export const fromHex = s => Uint8Array.from(s.match(/../g) ?? [], b => parseInt(b, 16));

export function sha256(bytes) {
  const len = bytes.length, total = ((len + 72) >> 6) << 6;
  const data = new Uint8Array(total), view = new DataView(data.buffer);
  data.set(bytes);
  data[len] = 0x80;
  view.setUint32(total - 8, Math.floor(len / 2 ** 29));
  view.setUint32(total - 4, (len << 3) >>> 0);
  const H = H0.slice(), w = new Int32Array(64);
  for (let at = 0; at < total; at += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(at + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      w[i] = w[i - 16] + w[i - 7] + (rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3)) + (rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10));
    }
    let [a, b, c, d, e, f, g, x] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (x + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      x = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    [a, b, c, d, e, f, g, x].forEach((v, i) => { H[i] = (H[i] + v) >>> 0; });
  }
  return H.map(v => v.toString(16).padStart(8, "0")).join("");
}

export const hashText = s => sha256(utf8(s));

// Walk a Merkle path the way halfsight/evidence/ledger.py builds it: 0x00 marks a leaf,
// 0x01 marks a pair, so one can never be passed off as the other.
export function merkleRoot(digest, path) {
  const tagged = (tag, hex) => sha256(Uint8Array.of(tag, ...fromHex(hex)));
  return path.reduce((node, [sibling, side]) => tagged(1, side === "R" ? node + sibling : sibling + node), tagged(0, digest));
}

// Recompute every hash in the chain. Returns {hashes, broken}: broken is the first bad index or -1.
export function checkChain(headers) {
  const hashes = headers.map(b => hashText(b.text));
  const broken = headers.findIndex((b, i) => {
    const block = JSON.parse(b.text);
    return block.index !== i || (i > 0 && block.prev_hash !== hashes[i - 1]);
  });
  return { hashes, broken };
}
