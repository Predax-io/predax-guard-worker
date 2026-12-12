/**
 * Setup help. Finds the site this API key belongs to, and tells predax.io when
 * the Worker is installed but cannot work (the hostname and the problem only,
 * never the key or visitor data), so the dashboard can say what is wrong.
 */
import { PX_WORKER_VERSION } from "./version.js";
const SITE_TTL_S = 3600;
const MISS_TTL_MS = 5 * 60 * 1e3;
const HELLO_EVERY_MS = 10 * 60 * 1e3;
const SITE_ID_SHAPE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HOST_SHAPE = /^[a-z0-9.-]{1,253}$/;
const memo = /* @__PURE__ */ new Map();
const hellos = /* @__PURE__ */ new Map();
function resetSetupState() {
  memo.clear();
  hellos.clear();
}
async function keyTag(apiKey) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(apiKey));
  return [...new Uint8Array(d)].slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function forgetSite(host) {
  memo.delete(host);
}
async function resolveSiteId(cfg, host, ctx) {
  if (cfg.siteId) return cfg.siteId;
  if (!HOST_SHAPE.test(host)) return null;
  const now = Date.now();
  const m = memo.get(host);
  if (m && now < m.until) return m.site;
  let cacheKey = null;
  try {
    cacheKey = `https://px-site.invalid/${await keyTag(cfg.apiKey)}/${encodeURIComponent(host)}`;
    const hit = await caches.default.match(cacheKey);
    if (hit) {
      const site2 = (await hit.text()).trim();
      if (SITE_ID_SHAPE.test(site2)) {
        memo.set(host, { site: site2, until: now + SITE_TTL_S * 1e3 });
        return site2;
      }
    }
  } catch {
  }
  let res;
  try {
    res = await fetch(`${cfg.base}/api/v1/guard/whoami?host=${encodeURIComponent(host)}`, { headers: { "x-api-key": cfg.apiKey, "x-px-worker": PX_WORKER_VERSION }, signal: AbortSignal.timeout(cfg.timeoutMs) });
  } catch (err) {
    console.log(`px: whoami failed (${err}); passing through`);
    memo.set(host, { site: null, until: now + 60 * 1e3 });
    return null;
  }
  if (res.status === 401 || res.status === 403) {
    sayHello(cfg, host, "key_rejected", ctx);
  } else if (res.status === 404) {
    sayHello(cfg, host, "site_unknown", ctx);
  }
  if (!res.ok) {
    console.log(`px: whoami status=${res.status}; passing through`);
    memo.set(host, { site: null, until: now + MISS_TTL_MS });
    return null;
  }
  let site = null;
  try {
    const d = await res.json();
    site = d && typeof d.site_id === "string" && SITE_ID_SHAPE.test(d.site_id) ? d.site_id : null;
  } catch {
    site = null;
  }
  memo.set(host, { site, until: now + (site ? SITE_TTL_S * 1e3 : MISS_TTL_MS) });
  if (site && cacheKey) {
    const put = caches.default.put(cacheKey, new Response(site, { headers: { "cache-control": `max-age=${SITE_TTL_S}` } })).catch(() => {
    });
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(put);
  }
  return site;
}
function sayHello(cfg, host, problem, ctx) {
  try {
    if (!HOST_SHAPE.test(host || "")) return;
    const k = `${problem}|${host}`;
    const now = Date.now();
    const last = hellos.get(k);
    if (last && now - last < HELLO_EVERY_MS) return;
    hellos.set(k, now);
    const p = fetch(`${cfg.base}/api/v1/guard/hello`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ host, problem, version: PX_WORKER_VERSION }), signal: AbortSignal.timeout(cfg.timeoutMs) }).catch(() => {
    });
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
  } catch {
  }
}
export {
  forgetSite,
  resetSetupState,
  resolveSiteId,
  sayHello
};
