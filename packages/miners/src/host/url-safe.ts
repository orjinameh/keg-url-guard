// URL_SAFE_GENERAL: two published threat feeds, a security DNS filter, and Keg's fintech lookalike rules.
import { phishingScan, sharedHost } from "../miners.ts";
import { reply, param } from "./http.ts";
import { visit, inspect, domainAge, scripts, destinations } from "./page.ts";

const FEEDS = [
  { name: "OpenPhish", url: "https://openphish.com/feed.txt" },
  { name: "CERT Polska", url: "https://hole.cert.pl/domains/v2/domains.txt" },
];
const DNS_SOURCE = "Cloudflare security DNS";
const TTL_MS = 10 * 60_000;
const cache = new Map<string, { at: number; urls: Set<string>; hosts: Set<string> }>();

const norm = (u: string) => u.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/\/+$/, "");
const hostOf = (u: string) => norm(u).split(/[/?#]/)[0].split("@").pop()!.replace(/:\d+$/, "").replace(/\.$/, "");

async function feed(f: (typeof FEEDS)[number]) {
  const hit = cache.get(f.name);
  if (hit && Date.now() - hit.at < TTL_MS) return hit;
  const res = await fetch(f.url, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`${f.name} HTTP ${res.status}`);
  const entry = { at: Date.now(), urls: new Set<string>(), hosts: new Set<string>() };
  for (const line of (await res.text()).split("\n")) {
    const v = line.trim();
    if (!v || v.startsWith("#")) continue;
    // A full URL flags only that URL. A bare domain flags the host and its subdomains.
    if (v.includes("/")) entry.urls.add(norm(v));
    else entry.hosts.add(v.toLowerCase());
  }
  if (!entry.urls.size && !entry.hosts.size) throw new Error(`${f.name} returned an empty list`);
  cache.set(f.name, entry);
  return entry;
}

async function dns(server: string, host: string) {
  const res = await fetch(`https://${server}/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(4000),
  });
  if (!res.ok) throw new Error(`${server} HTTP ${res.status}`);
  return (await res.json()) as { Status: number; Answer?: { data: string }[] };
}

export default async function handler(req: any, res: any) {
  const url = param(req, "url");
  if (!url) return reply(res, 400, { error: "url is required" });
  const scan = phishingScan({ url });
  if (scan.status === "invalid") return reply(res, 400, { error: scan.reason });

  const host = hostOf(url);
  const parents = host.split(".").map((_, i, a) => a.slice(i).join(".")).filter((h) => h.includes("."));
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const [results, plain, filtered, page, age] = await Promise.all([
    Promise.allSettled(FEEDS.map(feed)),
    isIp ? null : dns("cloudflare-dns.com", host).catch(() => null),
    isIp ? null : dns("security.cloudflare-dns.com", host).catch(() => null),
    visit(url).catch(() => null),
    // Free-hosting subdomains have no registration of their own.
    isIp || sharedHost(host) ? null : domainAge(host),
  ]);
  const checked: string[] = [];
  const flagged: string[] = [];
  results.forEach((r, i) => {
    if (r.status !== "fulfilled") return;
    checked.push(FEEDS[i].name);
    // The address a redirect ends on is checked against the same lists.
    const landed = page ? [page.url.hostname, ...page.url.hostname.split(".").map((_, j, a) => a.slice(j).join("."))] : [];
    const listed = [...parents, ...landed.filter((h) => h.includes("."))].some((h) => r.value.hosts.has(h));
    if (listed || r.value.urls.has(norm(url)) || (page && r.value.urls.has(norm(page.url.href)))) flagged.push(FEEDS[i].name);
  });
  // With no feed read, "0 detections" would be untrue, so fail instead.
  if (!checked.length) return reply(res, 503, { error: "no phishing feed could be read" });
  // The filtering resolver answers 0.0.0.0 for names it blocks as malware or phishing.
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
  const danger = official ? null
    : sends?.bot ? `The page's code sends data to ${sends.bot}`
    : takesSecrets && sends?.outside ? `The page takes a password or recovery phrase and can send data to ${sends.outside}`
    : seen?.asksForSecret ? "The page asks for a wallet recovery phrase or private key"
    : seen?.asksForPassword && seen.brand ? `The page mentions ${seen.brand} and asks for a password on an unofficial address`
    : endScan?.status === "suspicious" ? `It redirects to ${endHost}, which appears to imitate ${endScan.imitates}`
    : age !== null && age < 30 ? `The domain was registered only ${age} days ago`
    : null;
  const checks = [
    { name: "Threat lists", ok: !flagged.length, result: flagged.length ? `Listed by ${flagged.join(", ")}` : `Not listed by ${checked.length} sources` },
    { name: "Address", ok: scan.status !== "suspicious" && !shared?.word, result: scan.status === "suspicious" ? `Imitates ${scan.imitates}` : official ? "Official brand domain" : shared ? `Free hosting on ${shared.platform}` : "No brand imitation found" },
    { name: "Redirects", ok: page ? endScan?.status !== "suspicious" : null, result: !page ? "Page could not be reached" : moved ? `Ends on ${endHost}` : "Stays on the same site" },
    { name: "Page", ok: seen ? !seen.asksForSecret && !(seen.asksForPassword && seen.brand && !official) : null, result: !seen ? "Page could not be read" : seen.asksForSecret ? "Asks for a recovery phrase or private key" : seen.asksForPassword ? "Has a password box" : "No password or phrase box in its HTML" },
    { name: "Data sent", ok: !sends ? null : !(sends.bot || (takesSecrets && sends.outside)), result: !sends ? "Page could not be read" : sends.bot ? `Code sends to ${sends.bot}` : sends.outside ? `Can send to ${sends.outside}` : "No bot, webhook or outside form found" },
    { name: "Domain age", ok: age === null ? null : official || age >= 30, result: age === null ? "Not available" : `Registered ${age.toLocaleString("en")} days ago` },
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
    url, verdict, detections: flagged.length, summary: `${verdict}: ${why}`,
    sources_checked: checked, flagged_by: flagged, checks, checked_at: new Date().toISOString(),
  });
}
