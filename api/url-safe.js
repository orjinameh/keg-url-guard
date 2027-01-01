// packages/miners/src/crypto.ts
var MASK = (1n << 64n) - 1n;
var P = 2n ** 256n - 2n ** 32n - 977n;

// packages/miners/src/miners.ts
var DATA = new URL("../data/", import.meta.url);
var OFFICIAL_DOMAINS = [
  "paystack.com",
  "flutterwave.com",
  "moniepoint.com",
  "opayweb.com",
  "kuda.com",
  "palmpay.com",
  "yellowcard.io",
  "quidax.com",
  "quidax.io",
  "luno.com",
  "chipper.cash",
  "chippercash.com"
];
var BRANDS = [...OFFICIAL_DOMAINS.map((d) => [d.split(".")[0], d]), ["opay", "opayweb.com"]];
var BAIT = /^(ng|app|login|verify|secure|bonus|wallet|pay|support)/;
var GLYPHS = { "0": "o", "1": "l", "3": "e", "5": "s", "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i" };
var skeleton = (s) => [...s].map((c) => GLYPHS[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");
function distance(a, b) {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++)
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length];
}
function phishingScan(input) {
  let host;
  try {
    const raw = input.url.trim().toLowerCase();
    const authority = raw.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0];
    host = authority.split("@").pop().replace(/:\d+$/, "").replace(/\.$/, "");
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
      const reason = sk === brand && label !== brand ? "lookalike characters" : label === brand || sk.split("-").includes(brand) || sk.startsWith(brand) && BAIT.test(sk.slice(brand.length)) ? "brand name on an unlisted domain" : brand.length >= 5 && sk.includes(brand) ? "brand embedded in hostname" : brand.length >= 5 && distance(sk, brand) === 1 ? "one-character typo" : null;
      if (reason) return { status: "suspicious", host, imitates: d, reason };
    }
  }
  return { status: "no_match", host, note: "No imitation of a listed brand. This is not a safety guarantee." };
}
var SHARED_HOSTS = [
  "vercel.app",
  "netlify.app",
  "pages.dev",
  "workers.dev",
  "r2.dev",
  "github.io",
  "web.app",
  "firebaseapp.com",
  "onrender.com",
  "herokuapp.com",
  "railway.app",
  "fly.dev",
  "replit.app",
  "repl.co",
  "glitch.me",
  "surge.sh",
  "lovable.app",
  "framer.app",
  "framer.website",
  "webflow.io",
  "wixsite.com",
  "weebly.com",
  "godaddysites.com",
  "blogspot.com",
  "wordpress.com",
  "carrd.co",
  "000webhostapp.com",
  "ngrok-free.app",
  "trycloudflare.com"
];
var MONEY_WORDS = /exchange|wallet|airdrop|claim|verify|login|bonus|giveaway|reward|bank|pay|swap|invest|mining|recover|kyc/;
var PI_NAMES = ["pi", "pinet", "minepi", "pinetwork"];
function sharedHost(host) {
  const platform = SHARED_HOSTS.find((h) => host.endsWith("." + h));
  if (!platform) return null;
  const name = host.slice(0, -platform.length - 1);
  const word = name.split(/[.-]/).find((t) => PI_NAMES.includes(t)) ?? name.match(MONEY_WORDS)?.[0];
  return { platform, word };
}

// packages/miners/src/host/http.ts
var param = (req, name) => new URL(req.url, "http://localhost").searchParams.get(name)?.trim() ?? "";
function reply(res, status, body) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(body));
}

// packages/miners/src/host/page.ts
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import { BlockList, isIP } from "node:net";
var LIMIT = 1e6;
var blocked = new BlockList();
for (const [ip, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 3]
]) blocked.addSubnet(ip, bits);
var global6 = new BlockList();
global6.addSubnet("2000::", 3, "ipv6");
var isPublic = (ip) => isIP(ip) === 4 ? !blocked.check(ip) : isIP(ip) === 6 && global6.check(ip, "ipv6");
var safeLookup = (host, options, done) => dns.lookup(host, { ...options, all: true }, (err, list) => {
  if (err) return done(err);
  if (!list.length || !list.every((a) => isPublic(a.address))) return done(new Error("not a public address"));
  return options.all ? done(null, list) : done(null, list[0].address, list[0].family);
});
function get(url) {
  return new Promise((resolve, reject) => {
    const req = (url.protocol === "https:" ? https : http).get(url, {
      lookup: safeLookup,
      signal: AbortSignal.timeout(4e3),
      headers: { "user-agent": "Mozilla/5.0 (compatible; KegURLGuard/1.0)", accept: "text/html", "accept-encoding": "identity" }
    }, (res) => {
      let body = "";
      const done = () => resolve({ status: res.statusCode ?? 0, location: res.headers.location, body });
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        body += chunk;
        if (body.length >= LIMIT) {
          done();
          req.destroy();
        }
      });
      res.on("end", done);
      res.on("error", reject);
    });
    req.on("error", reject);
  });
}
async function visit(start, fetcher = get) {
  let url = new URL(/^https?:\/\//i.test(start) ? start : `https://${start}`);
  for (let i = 0; i < 5; i++) {
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (url.port || isIP(host) && !isPublic(host)) throw new Error("address not allowed");
    const hop = await fetcher(url);
    if (hop.status < 300 || hop.status >= 400 || !hop.location) return { url, ...hop };
    url = new URL(hop.location, url);
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("redirects outside the web");
  }
  throw new Error("too many redirects");
}
var SECRET = /pass\s?phrase|(seed|recovery|secret)\s?phrase|mnemonic|private\s?key|\b(12|24)[- ]word/i;
var BRANDS2 = /paystack|flutterwave|moniepoint|\bopay\b|\bkuda\b|palmpay|yellow ?card|quidax|\bluno\b|chipper ?cash|pi network|pi wallet/i;
function inspect(html) {
  const fields = html.match(/<(input|textarea)\b[^>]*>/gi) ?? [];
  const typed = fields.filter((f) => !/type\s*=\s*["']?(hidden|submit|button|checkbox|radio|search)/i.test(f));
  const text = html.replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ");
  return {
    asksForSecret: typed.some((f) => SECRET.test(f)) || typed.some((f) => /^<textarea/i.test(f)) && SECRET.test(text),
    asksForPassword: typed.some((f) => /type\s*=\s*["']?password/i.test(f)),
    brand: text.match(BRANDS2)?.[0] ?? null
  };
}
async function domainAge(host) {
  if (isIP(host)) return null;
  const labels = host.split(".");
  const take = labels.length > 2 && /^(com|co|org|net|gov|edu)$/.test(labels[labels.length - 2]) ? 3 : 2;
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(labels.slice(-take).join("."))}`, {
      headers: { accept: "application/rdap+json" },
      signal: AbortSignal.timeout(4e3)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const at = Date.parse(data.events?.find((e) => e.eventAction === "registration")?.eventDate);
    return Number.isFinite(at) ? Math.floor((Date.now() - at) / 864e5) : null;
  } catch {
    return null;
  }
}
var BOTS = [["a Telegram bot", /api\.telegram\.org\/bot/i], ["a Discord webhook", /discord(app)?\.com\/api\/webhooks/i]];
var RELAY = /formspree\.io|formsubmit\.co|api\.web3forms\.com|getform\.io|script\.google\.com\/macros/i;
async function scripts(html, base, fetcher = get) {
  const own = [];
  for (const [, src] of html.matchAll(/<script\b[^>]*?\ssrc\s*=\s*["']([^"']+)["']/gi)) {
    let url;
    try {
      url = new URL(src, base);
    } catch {
      continue;
    }
    if (url.host === base.host) own.push(url.href);
  }
  const read = await Promise.allSettled(own.slice(0, 4).map((u) => visit(u, fetcher)));
  return read.map((r) => r.status === "fulfilled" && r.value.status < 400 ? r.value.body : "").join("\n");
}
function destinations(html, code, base) {
  const all = `${html}
${code}`;
  const bot = BOTS.find(([, pattern]) => pattern.test(all))?.[0] ?? null;
  let outside = all.match(RELAY)?.[0] ?? null;
  for (const [, action] of html.matchAll(/<form\b[^>]*?\saction\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const to = new URL(action, base);
      if (/^https?:$/.test(to.protocol) && to.host !== base.host) outside = to.host;
    } catch {
    }
  }
  return { bot, outside };
}

// packages/miners/src/host/url-safe.ts
var FEEDS = [
  { name: "OpenPhish", url: "https://openphish.com/feed.txt" },
  { name: "CERT Polska", url: "https://hole.cert.pl/domains/v2/domains.txt" }
];
var DNS_SOURCE = "Cloudflare security DNS";
var TTL_MS = 10 * 6e4;
var cache = /* @__PURE__ */ new Map();
var norm = (u) => u.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/+$/, "");
var hostOf = (u) => norm(u).split(/[/?#]/)[0].split("@").pop().replace(/:\d+$/, "").replace(/\.$/, "");
async function feed(f) {
  const hit = cache.get(f.name);
  if (hit && Date.now() - hit.at < TTL_MS) return hit;
  const res = await fetch(f.url, { signal: AbortSignal.timeout(8e3) });
  if (!res.ok) throw new Error(`${f.name} HTTP ${res.status}`);
  const entry = { at: Date.now(), urls: /* @__PURE__ */ new Set(), hosts: /* @__PURE__ */ new Set() };
  for (const line of (await res.text()).split("\n")) {
    const v = line.trim();
    if (!v || v.startsWith("#")) continue;
    if (v.includes("/")) entry.urls.add(norm(v));
    else entry.hosts.add(v.toLowerCase());
  }
  if (!entry.urls.size && !entry.hosts.size) throw new Error(`${f.name} returned an empty list`);
  cache.set(f.name, entry);
  return entry;
}
async function dns2(server, host) {
  const res = await fetch(`https://${server}/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(4e3)
  });
  if (!res.ok) throw new Error(`${server} HTTP ${res.status}`);
  return await res.json();
}
async function handler(req, res) {
  const url = param(req, "url");
  if (!url) return reply(res, 400, { error: "url is required" });
  const scan = phishingScan({ url });
  if (scan.status === "invalid") return reply(res, 400, { error: scan.reason });
  const host = hostOf(url);
  const parents = host.split(".").map((_, i, a) => a.slice(i).join(".")).filter((h) => h.includes("."));
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const [results, plain, filtered, page, age] = await Promise.all([
    Promise.allSettled(FEEDS.map(feed)),
    isIp ? null : dns2("cloudflare-dns.com", host).catch(() => null),
    isIp ? null : dns2("security.cloudflare-dns.com", host).catch(() => null),
    visit(url).catch(() => null),
    // Free-hosting subdomains have no registration of their own.
    isIp || sharedHost(host) ? null : domainAge(host)
  ]);
  const checked = [];
  const flagged = [];
  results.forEach((r, i) => {
    if (r.status !== "fulfilled") return;
    checked.push(FEEDS[i].name);
    const landed = page ? [page.url.hostname, ...page.url.hostname.split(".").map((_, j, a) => a.slice(j).join("."))] : [];
    const listed = [...parents, ...landed.filter((h) => h.includes("."))].some((h) => r.value.hosts.has(h));
    if (listed || r.value.urls.has(norm(url)) || page && r.value.urls.has(norm(page.url.href))) flagged.push(FEEDS[i].name);
  });
  if (!checked.length) return reply(res, 503, { error: "no phishing feed could be read" });
  if (filtered) {
    checked.push(DNS_SOURCE);
    if (filtered.Answer?.some((x) => x.data === "0.0.0.0")) flagged.push(DNS_SOURCE);
  }
  const resolves = isIp || Boolean(plain?.Answer?.length);
  const shared = sharedHost(host);
  const official = scan.status === "official";
  const endHost = page?.url.hostname ?? host;
  const moved = endHost.replace(/^www\./, "") !== host.replace(/^www\./, "");
  const endScan = moved ? phishingScan({ url: endHost }) : null;
  const seen = page && page.status < 400 ? inspect(page.body) : null;
  const code = page && seen ? await scripts(page.body, page.url) : "";
  const sends = page && seen ? destinations(page.body, code, page.url) : null;
  const takesSecrets = Boolean(seen?.asksForSecret || seen?.asksForPassword);
  const danger = official ? null : sends?.bot ? `The page's code sends data to ${sends.bot}` : takesSecrets && sends?.outside ? `The page takes a password or recovery phrase and can send data to ${sends.outside}` : seen?.asksForSecret ? "The page asks for a wallet recovery phrase or private key" : seen?.asksForPassword && seen.brand ? `The page mentions ${seen.brand} and asks for a password on an unofficial address` : endScan?.status === "suspicious" ? `It redirects to ${endHost}, which appears to imitate ${endScan.imitates}` : age !== null && age < 30 ? `The domain was registered only ${age} days ago` : null;
  const checks = [
    { name: "Threat lists", ok: !flagged.length, result: flagged.length ? `Listed by ${flagged.join(", ")}` : `Not listed by ${checked.length} sources` },
    { name: "Address", ok: scan.status !== "suspicious" && !shared?.word, result: scan.status === "suspicious" ? `Imitates ${scan.imitates}` : official ? "Official brand domain" : shared ? `Free hosting on ${shared.platform}` : "No brand imitation found" },
    { name: "Redirects", ok: page ? endScan?.status !== "suspicious" : null, result: !page ? "Page could not be reached" : moved ? `Ends on ${endHost}` : "Stays on the same site" },
    { name: "Page", ok: seen ? !seen.asksForSecret && !(seen.asksForPassword && seen.brand && !official) : null, result: !seen ? "Page could not be read" : seen.asksForSecret ? "Asks for a recovery phrase or private key" : seen.asksForPassword ? "Has a password box" : "No password or phrase box in its HTML" },
    { name: "Data sent", ok: !sends ? null : !(sends.bot || takesSecrets && sends.outside), result: !sends ? "Page could not be read" : sends.bot ? `Code sends to ${sends.bot}` : sends.outside ? `Can send to ${sends.outside}` : "No bot, webhook or outside form found" },
    { name: "Domain age", ok: age === null ? null : official || age >= 30, result: age === null ? "Not available" : `Registered ${age.toLocaleString("en")} days ago` }
  ];
  let verdict = "Unknown";
  let why = plain ? `${host} does not resolve, so there is nothing to judge.` : "DNS could not be checked.";
  if (flagged.length) {
    verdict = "Malicious";
    why = `${flagged.length} of ${checked.length} sources flag it: ${flagged.join(", ")}.`;
  } else if (scan.status === "suspicious") {
    verdict = "Suspicious";
    why = `It appears to imitate ${scan.imitates} (${scan.reason}), though none of ${checked.length} sources lists it.`;
  } else if (danger) {
    verdict = "Suspicious";
    why = `${danger}. None of ${checked.length} sources lists it.`;
  } else if (shared?.word) {
    verdict = "Suspicious";
    why = `It uses the money-related name "${shared.word}" on ${shared.platform}, where anyone can publish. None of ${checked.length} sources lists it yet.`;
  } else if (shared) {
    why = `Anyone can publish on ${shared.platform}. None of ${checked.length} sources lists it, but that is not enough to call it safe.`;
  } else if (scan.status === "official" || resolves) {
    verdict = "Safe";
    why = `0 of ${checked.length} sources flag it (${checked.join(", ")}). A new threat may not be listed yet.`;
  }
  reply(res, 200, {
    url,
    verdict,
    detections: flagged.length,
    summary: `${verdict}: ${why}`,
    sources_checked: checked,
    flagged_by: flagged,
    checks,
    checked_at: (/* @__PURE__ */ new Date()).toISOString()
  });
}
export {
  handler as default
};
