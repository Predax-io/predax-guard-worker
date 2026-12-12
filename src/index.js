/**
 * Predax Guard Worker. Asks predax.io what to do with each page view and does it.
 * Fails open: any error, timeout or missing setting serves the page. Only an
 * explicit answer from predax.io can refuse a visitor, and only when DRY_RUN is
 * off here and dry run is off for the site on predax.io.
 */
import { FORWARD_HEADERS, verdictHeaders } from "./headers.js";
import { PX_WORKER_VERSION } from "./version.js";
import { isAsset, isCountable } from "./counters.js";
import { beaconScript, mergeRobots, trapLink } from "./beacon.js";
import { readConfig } from "./config.js";
import { confirmProbeBlock, getProbeList, matchProbe, probeRefusal, reportProbe } from "./probes.js";
import { GuardWindow } from "./window.js";
import { forgetSite, resolveSiteId, sayHello } from "./setup.js";
const NO_STORE = "private, no-store";
const MAX_RENDERED_BODY = 512;
const NONCE_SHAPE = /^[0-9a-f]{1,16}[.][0-9a-f]{32}$/;
const OWNER_COOKIE = "__Host-px_owner";
const OWNER_PASS_SHAPE = /^o1\.[0-9]{1,6}\.[0-9a-f]{1,12}\.[0-9a-f]{1,32}\.[0-9a-f]{32}$/;
const LINK_SHAPE = /^[A-Za-z0-9_-]{20,64}$/;
const MAX_OWNER_AGE = 31 * 86400;
var stdin_default = { async fetch(request, env, ctx) {
  try {
    return await handle(request, env, ctx);
  } catch (err) {
    console.log(`px: unhandled, serving origin: ${err}`);
    return fetch(request);
  }
} };
async function handle(request, env, ctx) {
  const cfg = readConfig(env);
  const url = new URL(request.url);
  if (url.hostname.endsWith(".workers.dev")) {
    return new Response("Predax Guard is installed. Add a route for your own domain to use it.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": NO_STORE } });
  }
  const host = url.hostname.toLowerCase();
  cfg.host = host;
  cfg.ctx = ctx;
  if (!cfg.ready) {
    console.log("px: PREDAX_API_KEY missing; passing through");
    sayHello(cfg, host, "no_key", ctx);
    return fetch(request);
  }
  if (!cfg.siteId) {
    const siteId = await resolveSiteId(cfg, host, ctx);
    if (!siteId) return fetch(request);
    cfg.siteId = siteId;
    cfg.siteResolved = true;
  }
  if (url.pathname === cfg.prefix || url.pathname.startsWith(cfg.prefix + "/")) {
    return handleInternal(request, url, cfg);
  }
  const ip = request.headers.get("cf-connecting-ip") || "";
  if (cfg.probes && ip) {
    const list = await getProbeList(cfg, ctx);
    const category = list && list.mode !== "off" ? matchProbe(url.pathname, list.categories) : null;
    if (category) {
      if (list.mode === "block" && !cfg.dryRun) {
        if (await confirmProbeBlock(cfg, ctx, ip, category)) return probeRefusal();
      } else {
        reportProbe(cfg, ctx, ip, category);
      }
    }
  }
  if (cfg.trap && url.pathname === "/robots.txt") {
    return handleRobots(request, cfg);
  }
  const gateable = isNavigation(request, url, cfg.ungatedPrefixes);
  let verdict = null;
  if (gateable && ip) {
    verdict = await getVerdict(request, cfg, ip, ctx);
  }
  if (verdict && verdict.action === "refuse" && !cfg.dryRun) {
    countRequest(env, url, cfg, ctx, ip, verdict.status_code || 403, true);
    return new Response(verdict.message || "Automated access is not permitted.", { status: verdict.status_code || 403, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": NO_STORE } });
  }
  const response = await fetch(request);
  const contentType = response.headers.get("content-type");
  const authWalled = gateable && !contentType && (response.status === 401 || response.status === 403);
  countRequest(env, url, cfg, ctx, ip, response.status, isCountable(url.pathname, contentType) || authWalled);
  if (!gateable) return response;
  return injectInto(response, cfg, ctx);
}
const UNGATE_REFUSED = /%2f|%5c|%252f|%255c|;|\.\./i;
function isUngatable(pathname) {
  return typeof pathname === "string" && !UNGATE_REFUSED.test(pathname);
}
function safeArray(v) {
  return Array.isArray(v) ? v : [];
}
function isNavigation(request, url, ungatedPrefixes = []) {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  if (isAsset(url.pathname)) return false;
  if (NEVER_GATED.has(url.pathname)) return false;
  if (isUngatable(url.pathname) && safeArray(ungatedPrefixes).some((p) => p && (url.pathname.startsWith(p) || p.endsWith("/") && url.pathname === p.slice(0, -1)))) {
    return false;
  }
  const dest = (request.headers.get("sec-fetch-dest") || "").toLowerCase();
  if (dest) return dest === "document";
  const accept = (request.headers.get("accept") || "").toLowerCase();
  if (!accept) return true;
  return accept.includes("text/html") || accept.includes("*/*");
}
const NEVER_GATED = /* @__PURE__ */ new Set(["/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/favicon.ico", "/.well-known/security.txt", "/ads.txt", "/app-ads.txt"]);
async function getVerdict(request, cfg, ip, ctx) {
  const headers = verdictHeaders(request.headers);
  const ownerPass = readOwnerPass(request.headers.get("cookie"));
  const cacheKey = await verdictCacheKey(cfg, ip, headers, ownerPass);
  const cache = caches.default;
  const navKey = cfg.verdictTtl > 0 ? navCountKey(cacheKey) : null;
  let pending = 0;
  if (navKey) {
    try {
      const n = await cache.match(navKey);
      if (n) pending = Math.max(0, Math.min(1e3, parseInt(await n.text(), 10) || 0));
    } catch {
    }
  }
  const forceReport = pending > 0 && pending < 1e3 && (pending + 1) % cfg.navReportEvery === 0;
  if (cfg.verdictTtl > 0 && !forceReport) {
    try {
      const hit = await cache.match(cacheKey);
      if (hit) {
        putNavCount(cache, navKey, pending + 1, ctx);
        return await hit.json();
      }
    } catch {
    }
  }
  const body = { site_id: cfg.siteId, ip, headers };
  if (pending > 0) body.nav_count = pending;
  if (ownerPass) body.owner_pass = ownerPass;
  if (navKey && pending > 0) {
    try {
      await cache.put(navKey, navCountResponse(0));
    } catch {
    }
  }
  let data = null;
  try {
    const res = await fetch(`${cfg.base}/api/v1/guard/verdict`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey, "x-px-worker": PX_WORKER_VERSION, "x-px-host": cfg.host || "" }, body: JSON.stringify(body), signal: AbortSignal.timeout(cfg.timeoutMs) });
    if (!res.ok) {
      console.log(`px: verdict status=${res.status}; serving`);
      if (res.status === 401 || res.status === 403) sayHello(cfg, cfg.host, "key_rejected", cfg.ctx);
      if (res.status === 404) {
        if (cfg.siteResolved) forgetSite(cfg.host);
        sayHello(cfg, cfg.host, "site_unknown", cfg.ctx);
      }
      if (res.status === 429) putNavCount(cache, navKey, pending + 1, ctx);
      return null;
    }
    data = await res.json();
  } catch (err) {
    console.log(`px: verdict failed (${err}); serving`);
    if (!err || err.name !== "TimeoutError") putNavCount(cache, navKey, pending + 1, ctx);
    return null;
  }
  if (!data || typeof data.action !== "string") return null;
  const slim = { action: data.action, reason: data.reason || null, message: data.message || null, status_code: data.status_code || null };
  if (cfg.verdictTtl > 0 && data.cacheable !== false) {
    try {
      ctx.waitUntil(cache.put(cacheKey, new Response(JSON.stringify(slim), { headers: { "content-type": "application/json", "cache-control": `max-age=${cfg.verdictTtl}` } })));
    } catch {
    }
  }
  return slim;
}
function navCountKey(cacheKey) {
  return new Request(`${cacheKey.url}/n`);
}
function putNavCount(cache, navKey, n, ctx) {
  if (!navKey) return;
  try {
    ctx.waitUntil(cache.put(navKey, navCountResponse(n)).catch(() => {
    }));
  } catch {
  }
}
function navCountResponse(n) {
  return new Response(String(Math.max(0, Math.min(1e3, n))), { headers: { "content-type": "text/plain", "cache-control": "max-age=600" } });
}
function readOwnerPass(cookieHeader) {
  if (!cookieHeader || cookieHeader.length > 8192) return null;
  for (const part of cookieHeader.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() !== OWNER_COOKIE) continue;
    const v = part.slice(i + 1).trim();
    return OWNER_PASS_SHAPE.test(v) ? v : null;
  }
  return null;
}
async function verdictCacheKey(cfg, ip, headers, ownerPass = null) {
  const raw = FORWARD_HEADERS.map((n) => `${n}=${headers[n] || ""}`).join("\n").toLowerCase();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  const fp = [...new Uint8Array(digest)].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
  let ownerPart = "";
  if (ownerPass) {
    const od = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ownerPass));
    ownerPart = "/o/" + [...new Uint8Array(od)].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  return new Request(`https://px-verdict.invalid/${encodeURIComponent(cfg.siteId)}/${encodeURIComponent(ip)}/${fp}` + ownerPart);
}
async function injectInto(response, cfg, ctx) {
  const type = (response.headers.get("content-type") || "").toLowerCase();
  if (!type.includes("text/html")) return response;
  if (response.status !== 200) return response;
  if (!cfg.beacon && !cfg.trap) return response;
  let sig = null;
  if (cfg.trap) sig = await getTrapSig(cfg, ctx);
  const rewriter = new HTMLRewriter().on("body", { element(el) {
    if (sig) el.append(trapLink(cfg.prefix, sig), { html: true });
    if (cfg.beacon) {
      el.append(`<script src="${cfg.prefix}/b.js" defer><\/script>`, { html: true });
    }
  } });
  return rewriter.transform(response);
}
async function getTrapSig(cfg, ctx) {
  const cacheKey = new Request(`https://px-trap.invalid/${encodeURIComponent(cfg.siteId)}/sig`);
  const cache = caches.default;
  try {
    const hit = await cache.match(cacheKey);
    if (hit) {
      const d = await hit.json();
      if (d && d.sig) return d.sig;
    }
  } catch {
  }
  try {
    const res = await fetch(`${cfg.base}/api/v1/guard/trap-path?site_id=${encodeURIComponent(cfg.siteId)}`, { headers: { "x-api-key": cfg.apiKey }, signal: AbortSignal.timeout(cfg.timeoutMs) });
    if (!res.ok) return null;
    const d = await res.json();
    if (!d || !d.sig) return null;
    const ttl = Math.max(60, Math.min(86400, parseInt(d.expires_in, 10) || 3600));
    ctx.waitUntil(cache.put(cacheKey, new Response(JSON.stringify({ sig: d.sig }), { headers: { "content-type": "application/json", "cache-control": `max-age=${ttl}` } })));
    return d.sig;
  } catch (err) {
    console.log(`px: trap-path failed (${err}); no trap this time`);
    return null;
  }
}
async function handleInternal(request, url, cfg) {
  const rest = url.pathname.slice(cfg.prefix.length) || "/";
  const ip = request.headers.get("cf-connecting-ip") || "";
  if (rest === "/b.js") {
    return new Response(beaconScript(cfg.prefix), { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "public, max-age=86400" } });
  }
  if (rest === "/nonce") {
    if (!ip) return jsonNoStore({ nonce: null });
    const target = `${cfg.base}/api/v1/guard/nonce?site_id=${encodeURIComponent(cfg.siteId)}&ip=${encodeURIComponent(ip)}`;
    try {
      const res = await fetch(target, { headers: { "x-api-key": cfg.apiKey }, signal: AbortSignal.timeout(cfg.timeoutMs) });
      if (!res.ok) return jsonNoStore({ nonce: null });
      const d = await res.json();
      return jsonNoStore({ nonce: d && d.nonce ? d.nonce : null });
    } catch {
      return jsonNoStore({ nonce: null });
    }
  }
  if (rest === "/rendered") {
    if (request.method !== "POST") return new Response(null, { status: 405 });
    const declared = parseInt(request.headers.get("content-length") || "0", 10);
    let nonce = "";
    if (!(declared > MAX_RENDERED_BODY)) {
      try {
        const raw = await request.text();
        if (raw.length <= MAX_RENDERED_BODY) {
          const body = JSON.parse(raw);
          if (body && typeof body.nonce === "string") nonce = body.nonce.slice(0, 200);
        }
      } catch {
      }
    }
    if (nonce && !NONCE_SHAPE.test(nonce)) nonce = "";
    if (nonce && ip) {
      try {
        await fetch(`${cfg.base}/api/v1/guard/rendered`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey }, body: JSON.stringify({ site_id: cfg.siteId, ip, nonce }), signal: AbortSignal.timeout(cfg.timeoutMs) });
      } catch {
      }
    }
    return new Response(null, { status: 204, headers: { "cache-control": NO_STORE } });
  }
  if (rest.startsWith("/t/")) {
    const sig = rest.slice(3);
    try {
      await fetch(`${cfg.base}/api/v1/guard/trap-hit`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey }, body: JSON.stringify({ site_id: cfg.siteId, ip, sig }), signal: AbortSignal.timeout(cfg.timeoutMs) });
    } catch {
    }
    return new Response(null, { status: 404, headers: { "cache-control": NO_STORE } });
  }
  if (rest === "/owner") {
    return handleOwnerLink(request, url, cfg);
  }
  return new Response(null, { status: 404, headers: { "cache-control": NO_STORE } });
}
async function handleOwnerLink(request, url, cfg) {
  const t = url.searchParams.get("t") || "";
  const plain = { "content-type": "text/plain; charset=utf-8", "cache-control": NO_STORE, "referrer-policy": "no-referrer" };
  if (!LINK_SHAPE.test(t)) {
    return new Response("This link is not valid.", { status: 400, headers: plain });
  }
  if (request.method === "GET" || request.method === "HEAD") {
    return new Response(ownerConfirmPage(), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": NO_STORE, "referrer-policy": "no-referrer", "x-robots-tag": "noindex", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'" } });
  }
  if (request.method !== "POST") return new Response(null, { status: 405, headers: plain });
  try {
    const res = await fetch(`${cfg.base}/api/v1/guard/owner-pass/redeem`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey }, body: JSON.stringify({ site_id: cfg.siteId, link: t, ip: request.headers.get("cf-connecting-ip") || void 0 }), signal: AbortSignal.timeout(Math.max(cfg.timeoutMs, 3e3)) });
    if (res.ok) {
      const d = await res.json();
      if (d && typeof d.pass === "string" && OWNER_PASS_SHAPE.test(d.pass)) {
        const age = Math.max(60, Math.min(MAX_OWNER_AGE, parseInt(d.max_age, 10) || 0));
        return new Response(null, { status: 303, headers: { location: "/", "set-cookie": `${OWNER_COOKIE}=${d.pass}; Max-Age=${age}; Path=/; Secure; HttpOnly; SameSite=Lax`, "cache-control": NO_STORE, "referrer-policy": "no-referrer" } });
      }
    } else if (res.status === 404) {
      return new Response("This link has expired or was already used. Make a new one from your Predax dashboard.", { status: 410, headers: plain });
    }
  } catch {
  }
  return new Response("Could not confirm this link. If trying again says it has expired, make a new one from your Predax dashboard.", { status: 503, headers: plain });
}
function ownerConfirmPage() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Trust this browser</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#111}
button{font:inherit;padding:.6rem 1.2rem;border:0;border-radius:6px;background:#111;color:#fff;cursor:pointer}</style>
</head><body><h1>Trust this browser?</h1>
<p>Predax Guard will treat this browser as the site owner's for 30 days, so its rules never block you here.
Only continue on your own device.</p>
<form method="post"><button type="submit">Trust this browser</button></form>
</body></html>`;
}
async function handleRobots(request, cfg) {
  let body = null;
  let headers = { "content-type": "text/plain; charset=utf-8" };
  try {
    const res = await fetch(request);
    if (res.ok) {
      body = await res.text();
      const ct = res.headers.get("content-type");
      if (ct) headers["content-type"] = ct;
    }
  } catch {
  }
  return new Response(mergeRobots(body, cfg.prefix), { headers });
}
function jsonNoStore(obj) {
  return new Response(JSON.stringify(obj), { headers: { "content-type": "application/json", "cache-control": NO_STORE } });
}
function countRequest(env, url, cfg, ctx, ip, status, countable) {
  if (!cfg.report || !ip) return;
  if (!countable) return;
  try {
    const ns = env.PX_WINDOW;
    if (!ns || typeof ns.idFromName !== "function") return;
    const stub = ns.get(ns.idFromName(cfg.siteId));
    ctx.waitUntil(stub.fetch("https://px-window.invalid/count", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ events: [{ ip, path: url.pathname, status, ts: Date.now() }] }) }).catch(() => {
    }));
  } catch {
  }
}
export {
  GuardWindow,
  OWNER_COOKIE,
  OWNER_PASS_SHAPE,
  stdin_default as default,
  isNavigation,
  isUngatable,
  readOwnerPass
};
