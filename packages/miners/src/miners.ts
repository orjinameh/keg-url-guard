import { readFileSync, existsSync } from "node:fs";
import { sha256 } from "./crypto.ts";

const DATA = new URL("../data/", import.meta.url);

// ---------- 1. NUBAN (CBN revised standard, 2020) ----------
export const COMMERCIAL_BANKS: Record<string, string> = {
  "011": "First Bank", "032": "Union Bank", "033": "UBA", "035": "Wema", "044": "Access", "050": "Ecobank",
  "057": "Zenith", "058": "GTBank", "070": "Fidelity", "076": "Polaris", "082": "Keystone", "101": "Providus",
  "214": "FCMB", "215": "Unity", "221": "Stanbic IBTC", "232": "Sterling",
};
const WEIGHTS = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3];

/** institution: 3-digit bank code (padded 000) or 5-digit OFI code (prefixed 9). */
export function nubanCheckDigit(institution: string, serial: string): number {
  if (!/^(\d{3}|\d{5})$/.test(institution)) throw new Error("institution code must be 3 or 5 digits");
  if (!/^\d{9}$/.test(serial)) throw new Error("serial must be 9 digits");
  const code = institution.length === 3 ? "000" + institution : "9" + institution;
  const sum = [...(code + serial)].reduce((a, d, i) => a + Number(d) * WEIGHTS[i], 0);
  return (10 - (sum % 10)) % 10;
}

export function verifyNuban(input: { account: string; institution?: string }) {
  const { account, institution } = input;
  if (!/^\d{10}$/.test(account)) return { status: "invalid", reason: "account must be exactly 10 digits" };
  const check = (code: string) => nubanCheckDigit(code, account.slice(0, 9)) === Number(account[9]);
  const note = "A matching check digit does not prove the account exists or who owns it.";
  if (institution) return { status: check(institution) ? "checksum_match" : "checksum_mismatch", institution, note };
  const candidates = Object.entries(COMMERCIAL_BANKS).filter(([c]) => check(c)).map(([code, name]) => ({ code, name }));
  return { status: "candidates", candidates, scope: "listed commercial banks only; pass a 5-digit code for OFIs", note };
}

// ---------- 2. Ramp spread ----------
export interface Quote { source: string; bid: number; ask: number; timestamp: number }
const median = (v: number[]) => {
  const s = [...v].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
};

export function rampSpread(input: { pair: string; quotes: Quote[]; asOf: number; maxAgeSec: number }) {
  const valid = input.quotes.filter((q) => q.bid > 0 && q.ask >= q.bid);
  const fresh = valid.filter((q) => input.asOf - q.timestamp >= 0 && input.asOf - q.timestamp <= input.maxAgeSec);
  const snapshotSha256 = sha256(JSON.stringify(input.quotes));
  if (!fresh.length) return { status: "stale_or_empty", pair: input.pair, snapshotSha256 };
  const mid = median(fresh.map((q) => (q.bid + q.ask) / 2));
  const spreadBps = median(fresh.map((q) => ((q.ask - q.bid) / ((q.ask + q.bid) / 2)) * 10_000));
  return {
    status: "ok", pair: input.pair, mid, spreadBps: Math.round(spreadBps), sources: fresh.map((q) => q.source),
    discarded: input.quotes.length - fresh.length, asOf: input.asOf, snapshotSha256,
  };
}

/** Live ticker from Luno's public API. Unsupported pairs surface as errors, never as made-up prices. */
export async function lunoQuote(pair: string): Promise<Quote> {
  const res = await fetch(`https://api.luno.com/api/1/ticker?pair=${encodeURIComponent(pair)}`, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`Luno returned HTTP ${res.status} for ${pair}`);
  const j = (await res.json()) as { bid: string; ask: string; timestamp: number };
  return { source: "luno", bid: Number(j.bid), ask: Number(j.ask), timestamp: Math.floor(j.timestamp / 1000) };
}

// ---------- 3. Phishing ----------
export const OFFICIAL_DOMAINS = [
  "paystack.com", "flutterwave.com", "moniepoint.com", "opayweb.com", "kuda.com", "palmpay.com",
  "yellowcard.io", "quidax.com", "quidax.io", "luno.com", "chipper.cash", "chippercash.com",
];
// A brand is normally its domain name; OPay's domain is opayweb.com, so it is listed separately.
const BRANDS = [...OFFICIAL_DOMAINS.map((d) => [d.split(".")[0], d]), ["opay", "opayweb.com"]];
const BAIT = /^(ng|app|login|verify|secure|bonus|wallet|pay|support)/;
const GLYPHS: Record<string, string> = { "0": "o", "1": "l", "3": "e", "5": "s", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i" };
const skeleton = (s: string) => [...s].map((c) => GLYPHS[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");

function distance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++)
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}

export function phishingScan(input: { url: string }) {
  let host: string;
  try {
    const raw = input.url.trim().toLowerCase();
    const authority = raw.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0];
    host = authority.split("@").pop()!.replace(/:\d+$/, "").replace(/\.$/, "");
    if (!host.includes(".")) throw new Error();
  } catch {
    return { status: "invalid", reason: "not a domain or URL" };
  }
  const official = OFFICIAL_DOMAINS.find((d) => host === d || host.endsWith("." + d));
  if (official) return { status: "official", host, matches: official };
  const labels = host.split(".");
  for (const [brand, d] of BRANDS) {
    for (const label of labels.slice(0, -1)) {
      const sk = skeleton(label);
      const reason =
        sk === brand && label !== brand ? "lookalike characters" :
        label === brand || sk.split("-").includes(brand) || (sk.startsWith(brand) && BAIT.test(sk.slice(brand.length))) ? "brand name on an unlisted domain" :
        brand.length >= 5 && sk.includes(brand) ? "brand embedded in hostname" :
        brand.length >= 5 && distance(sk, brand) === 1 ? "one-character typo" : null;
      if (reason) return { status: "suspicious", host, imitates: d, reason };
    }
  }
  return { status: "no_match", host, note: "No imitation of a listed brand. This is not a safety guarantee." };
}

// Free hosting: anyone can publish a subdomain in minutes, so an unlisted one is never vouched for.
const SHARED_HOSTS = [
  "vercel.app", "netlify.app", "pages.dev", "workers.dev", "r2.dev", "github.io", "web.app", "firebaseapp.com",
  "onrender.com", "herokuapp.com", "railway.app", "fly.dev", "replit.app", "repl.co", "glitch.me", "surge.sh",
  "lovable.app", "framer.app", "framer.website", "webflow.io", "wixsite.com", "weebly.com", "godaddysites.com",
  "blogspot.com", "wordpress.com", "carrd.co", "000webhostapp.com", "ngrok-free.app", "trycloudflare.com",
];
const MONEY_WORDS = /exchange|wallet|airdrop|claim|verify|login|bonus|giveaway|reward|bank|pay|swap|invest|mining|recover|kyc/;
const PI_NAMES = ["pi", "pinet", "minepi", "pinetwork"];

/** Returns null unless the host is a subdomain of a free hosting service. */
export function sharedHost(host: string) {
  const platform = SHARED_HOSTS.find((h) => host.endsWith("." + h));
  if (!platform) return null;
  const name = host.slice(0, -platform.length - 1);
  const word = name.split(/[.-]/).find((t) => PI_NAMES.includes(t)) ?? name.match(MONEY_WORDS)?.[0];
  return { platform, word };
}

// ---------- 4. Sanctions ----------
export interface Listed { id: string; name: string; dob?: string; list: string }
const tokens = (s: string) =>
  s.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean).sort().join(" ");

export function screen(input: { name: string; birthYear?: number }, list: Listed[]) {
  const wanted = tokens(input.name);
  if (!wanted) return { status: "invalid", reason: "name is empty" };
  if (!list.length) return { status: "unavailable", reason: "no sanctions snapshot loaded; run pnpm snapshot:sanctions" };
  const hits = list.filter((e) => tokens(e.name) === wanted);
  const year = (d?: string) => Number(d?.match(/(19|20)\d\d/)?.[0]);
  const matches = hits.filter((e) => !input.birthYear || !year(e.dob) || year(e.dob) === input.birthYear);
  return {
    status: matches.length ? "potential_match" : hits.length ? "name_match_dob_mismatch" : "no_exact_match",
    matches: matches.length ? matches : hits, entriesScreened: list.length,
    note: "Exact token match on primary names only; aliases and fuzzy spellings are not covered.",
  };
}

export function loadSnapshot(dir: URL = DATA): Listed[] {
  const file = new URL("sanctions.json", dir);
  const sum = new URL("sanctions.sha256", dir);
  if (!existsSync(file) || !existsSync(sum)) return [];
  const raw = readFileSync(file, "utf8");
  if (sha256(raw) !== readFileSync(sum, "utf8").trim()) throw new Error("sanctions snapshot hash mismatch");
  return JSON.parse(raw) as Listed[];
}

// ---------- 5. Remittance SLA ----------
export function auditSla(input: {
  terms: { maxSpreadBps: number; maxSettlementSec: number; minPayout: number };
  observed: { spreadBps: number; initiatedAt: number; settledAt: number | null; payout: number; asOf: number };
}) {
  const { terms: t, observed: o } = input;
  const elapsedSec = (o.settledAt ?? o.asOf) - o.initiatedAt;
  const breaches: string[] = [];
  if (o.spreadBps > t.maxSpreadBps) breaches.push("spread_cap");
  if (elapsedSec > t.maxSettlementSec) breaches.push("settlement_window");
  if (o.settledAt !== null && o.payout < t.minPayout) breaches.push("short_payout");
  return { status: breaches.length ? "breach" : o.settledAt === null ? "pending" : "met", breaches, elapsedSec };
}

// ---------- 6. Gateway health ----------
export const HEALTH_TARGETS: Record<string, string> = {
  paystack: "https://status.paystack.com/api/v2/status.json",
  flutterwave: "https://status.flutterwave.com/api/v2/status.json",
};
export async function gatewayHealth(input: { gateway: string }) {
  const url = HEALTH_TARGETS[input.gateway];
  if (!url) return { status: "invalid", reason: `gateway must be one of ${Object.keys(HEALTH_TARGETS).join(", ")}` };
  const start = performance.now();
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(5000), redirect: "error" });
    const body = (await res.json().catch(() => null)) as { status?: { indicator?: string } } | null;
    const indicator = body?.status?.indicator;
    return {
      status: res.ok && indicator ? "reachable" : "unexpected_response", httpStatus: res.status,
      indicator: indicator ?? null, latencyMs: Math.round(performance.now() - start), checkedAt: new Date().toISOString(),
    };
  } catch (e) {
    return { status: "unreachable", reason: (e as Error).message, checkedAt: new Date().toISOString() };
  }
}
