// Dependency-free keccak256, secp256k1 and EIP-191/712 helpers, so `pnpm judge` runs offline.
// Testnet keys only: signing is not constant-time.
import { createHash, createHmac, randomBytes } from "node:crypto";

export type Hex = `0x${string}`;
export const toHex = (b: Uint8Array): Hex => `0x${Buffer.from(b).toString("hex")}`;
export const fromHex = (h: string): Buffer => Buffer.from(h.replace(/^0x/, ""), "hex");
export const sha256 = (d: string | Uint8Array): string => createHash("sha256").update(d).digest("hex");

const MASK = (1n << 64n) - 1n;
const rotl = (x: bigint, n: number) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK;
const RC = [0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n,
  0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

export function keccak256(data: Uint8Array | string): Hex {
  const input = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  const rate = 136;
  const padded = Buffer.alloc((Math.floor(input.length / rate) + 1) * rate);
  input.copy(padded);
  padded[input.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const s: bigint[] = Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= padded.readBigUInt64LE(off + i * 8);
    for (const rc of RC) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      for (let i = 0; i < 25; i++) s[i] ^= c[(i + 4) % 5] ^ rotl(c[(i + 1) % 5], 1);
      const b: bigint[] = Array(25).fill(0n);
      for (let x = 0; x < 5; x++)
        for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x + 5 * y]);
      for (let y = 0; y < 25; y += 5)
        for (let x = 0; x < 5; x++) s[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & MASK & b[((x + 2) % 5) + y]);
      s[0] ^= rc;
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return toHex(out);
}

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
type Pt = [bigint, bigint] | null;
const G: Pt = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a: bigint, m: bigint) => ((a % m) + m) % m;
function inv(a: bigint, m: bigint): bigint {
  let [r0, r1, t0, t1] = [mod(a, m), m, 1n, 0n];
  while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
  return mod(t0, m);
}
function add(a: Pt, b: Pt): Pt {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0] && mod(a[1] + b[1], P) === 0n) return null;
  const l = a[0] === b[0] ? mod(3n * a[0] * a[0] * inv(2n * a[1], P), P) : mod((b[1] - a[1]) * inv(b[0] - a[0], P), P);
  const x = mod(l * l - a[0] - b[0], P);
  return [x, mod(l * (a[0] - x) - a[1], P)];
}
function mul(k: bigint, p: Pt): Pt {
  let r: Pt = null;
  for (let q = p; k > 0n; k >>= 1n, q = add(q, q)) if (k & 1n) r = add(r, q);
  return r;
}
const word = (n: bigint): string => n.toString(16).padStart(64, "0");
const addressOfPoint = (p: [bigint, bigint]): Hex => `0x${keccak256(fromHex(word(p[0]) + word(p[1]))).slice(26)}`;

export const addressOf = (key: Hex): Hex => addressOfPoint(mul(BigInt(key), G)!);
export function newKey(): Hex {
  for (;;) { const k = BigInt(toHex(randomBytes(32))); if (k > 0n && k < N) return `0x${word(k)}`; }
}

export function sign(digest: Hex, key: Hex): Hex {
  const d = BigInt(key);
  const z = BigInt(digest);
  for (let i = 0; ; i++) {
    const k = BigInt(toHex(createHmac("sha256", fromHex(key)).update(fromHex(digest)).update(String(i)).digest()));
    if (k === 0n || k >= N) continue;
    const R = mul(k, G)!;
    const r = mod(R[0], N);
    let s = mod(inv(k, N) * (z + r * d), N);
    if (r === 0n || s === 0n) continue;
    let v = Number(R[1] & 1n);
    if (s > N / 2n) { s = N - s; v ^= 1; }
    return `0x${word(r)}${word(s)}${(27 + v).toString(16)}`;
  }
}

export function recover(digest: Hex, sig: Hex): Hex {
  const h = sig.slice(2);
  const r = BigInt("0x" + h.slice(0, 64));
  const s = BigInt("0x" + h.slice(64, 128));
  const v = parseInt(h.slice(128, 130), 16) - 27;
  if (h.length !== 130 || r <= 0n || r >= N || s <= 0n || s > N / 2n || (v !== 0 && v !== 1)) throw new Error("bad signature");
  let y = 1n;
  const y2 = mod(r ** 3n + 7n, P);
  for (let b = y2, e = (P + 1n) / 4n; e > 0n; e >>= 1n, b = mod(b * b, P)) if (e & 1n) y = mod(y * b, P);
  if (mod(y * y, P) !== y2) throw new Error("bad signature");
  if (Number(y & 1n) !== v) y = P - y;
  const ri = inv(r, N);
  const Q = add(mul(mod(s * ri, N), [r, y]), mul(mod(-BigInt(digest) * ri, N), G));
  if (!Q) throw new Error("bad signature");
  return addressOfPoint(Q);
}

export const eip191 = (message: string): Hex => {
  const m = Buffer.from(message, "utf8");
  return keccak256(Buffer.concat([Buffer.from(`\x19Ethereum Signed Message:\n${m.length}`), m]));
};

/** ABI-encode static values only (addresses, uints, bytes32). */
export const encodeWords = (values: (Hex | bigint | number)[]): Buffer =>
  fromHex(values.map((v) => (typeof v === "string" ? v.slice(2).toLowerCase().padStart(64, "0") : word(BigInt(v)))).join(""));
export const hashWords = (values: (Hex | bigint | number)[]): Hex => keccak256(encodeWords(values));
