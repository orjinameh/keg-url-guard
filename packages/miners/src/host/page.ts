// Reads a suspect page's HTML (scripts never run) and the domain's registration age.
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import { BlockList, isIP } from "node:net";

const LIMIT = 1_000_000;
const blocked = new BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]] as const) blocked.addSubnet(ip, bits);
const global6 = new BlockList();
global6.addSubnet("2000::", 3, "ipv6");

/** Only public addresses may be visited, so this server cannot be aimed at private networks. */
export const isPublic = (ip: string) =>
  isIP(ip) === 4 ? !blocked.check(ip) : isIP(ip) === 6 && global6.check(ip, "ipv6");

const safeLookup = (host: string, options: any, done: any) =>
  dns.lookup(host, { ...options, all: true }, (err, list: any) => {
    if (err) return done(err);
    if (!list.length || !list.every((a: any) => isPublic(a.address))) return done(new Error("not a public address"));
    return options.all ? done(null, list) : done(null, list[0].address, list[0].family);
  });

export type Hop = { status: number; location?: string; body: string };

export function get(url: URL): Promise<Hop> {
  return new Promise((resolve, reject) => {
    const req = (url.protocol === "https:" ? https : http).get(url, {
      lookup: safeLookup as any, signal: AbortSignal.timeout(4000),
      headers: { "user-agent": "Mozilla/5.0 (compatible; KegURLGuard/1.0)", accept: "text/html", "accept-encoding": "identity" },
    }, (res) => {
      let body = "";
      const done = () => resolve({ status: res.statusCode ?? 0, location: res.headers.location, body });
      res.setEncoding("utf8");
      res.on("data", (chunk) => { body += chunk; if (body.length >= LIMIT) { done(); req.destroy(); } });
      res.on("end", done);
      res.on("error", reject);
    });
    req.on("error", reject);
  });
}

/** Follows up to four redirects, checking every hop. */
export async function visit(start: string, fetcher = get) {
  let url = new URL(/^https?:\/\//i.test(start) ? start : `https://${start}`);
  for (let i = 0; i < 5; i++) {
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (url.port || (isIP(host) && !isPublic(host))) throw new Error("address not allowed");
    const hop = await fetcher(url);
    if (hop.status < 300 || hop.status >= 400 || !hop.location) return { url, ...hop };
    url = new URL(hop.location, url);
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("redirects outside the web");
  }
  throw new Error("too many redirects");
}

const SECRET = /pass\s?phrase|(seed|recovery|secret)\s?phrase|mnemonic|private\s?key|\b(12|24)[- ]word/i;
const BRANDS = /paystack|flutterwave|moniepoint|\bopay\b|\bkuda\b|palmpay|yellow ?card|quidax|\bluno\b|chipper ?cash|pi network|pi wallet/i;

export function inspect(html: string) {
  const fields = html.match(/<(input|textarea)\b[^>]*>/gi) ?? [];
  const typed = fields.filter((f) => !/type\s*=\s*["']?(hidden|submit|button|checkbox|radio|search)/i.test(f));
  const text = html.replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ");
  return {
    asksForSecret: typed.some((f) => SECRET.test(f)) || (typed.some((f) => /^<textarea/i.test(f)) && SECRET.test(text)),
    asksForPassword: typed.some((f) => /type\s*=\s*["']?password/i.test(f)),
    brand: text.match(BRANDS)?.[0] ?? null,
  };
}

/** Days since the domain was registered, from its registry's public RDAP record. Null if unavailable. */
export async function domainAge(host: string) {
  if (isIP(host)) return null;
  const labels = host.split(".");
  const take = labels.length > 2 && /^(com|co|org|net|gov|edu)$/.test(labels[labels.length - 2]) ? 3 : 2;
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(labels.slice(-take).join("."))}`, {
      headers: { accept: "application/rdap+json" }, signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    const data: any = await res.json();
    const at = Date.parse(data.events?.find((e: any) => e.eventAction === "registration")?.eventDate);
    return Number.isFinite(at) ? Math.floor((Date.now() - at) / 86_400_000) : null;
  } catch {
    return null;
  }
}

// Places a phishing kit commonly drops what victims type.
const BOTS = [["a Telegram bot", /api\.telegram\.org\/bot/i], ["a Discord webhook", /discord(app)?\.com\/api\/webhooks/i]] as const;
const RELAY = /formspree\.io|formsubmit\.co|api\.web3forms\.com|getform\.io|script\.google\.com\/macros/i;

/** The page's own script files, where single-page apps keep their sending code. At most four. */
export async function scripts(html: string, base: URL, fetcher = get) {
  const own: string[] = [];
  for (const [, src] of html.matchAll(/<script\b[^>]*?\ssrc\s*=\s*["']([^"']+)["']/gi)) {
    let url: URL;
    try { url = new URL(src, base); } catch { continue; }
    if (url.host === base.host) own.push(url.href);
  }
  const read = await Promise.allSettled(own.slice(0, 4).map((u) => visit(u, fetcher)));
  return read.map((r) => (r.status === "fulfilled" && r.value.status < 400 ? r.value.body : "")).join("\n");
}

/** Where the code is set up to send data. Nothing is executed, so hidden or obfuscated code is missed. */
export function destinations(html: string, code: string, base: URL) {
  const all = `${html}\n${code}`;
  const bot = BOTS.find(([, pattern]) => pattern.test(all))?.[0] ?? null;
  let outside: string | null = all.match(RELAY)?.[0] ?? null;
  for (const [, action] of html.matchAll(/<form\b[^>]*?\saction\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const to = new URL(action, base);
      if (/^https?:$/.test(to.protocol) && to.host !== base.host) outside = to.host;
    } catch { /* not an address */ }
  }
  return { bot, outside };
}
