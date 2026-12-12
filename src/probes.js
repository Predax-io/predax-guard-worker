/**
 * Matches request paths against the attack-probe list predax.io publishes.
 * Only the category is reported, never the path.
 */
const NO_STORE = "private, no-store";
const MEMO_MS = 6e4;
const RETRY_MS = 6e4;
const REPORT_EVERY_MS = 6e4;
const REPORT_MEMO_MAX = 1e3;
const MAX_LIST_TTL = 3600;
const MIN_PATTERN_LEN = 4;
const LIVE_MODE_MS = 15e3;
const DEMOTED_LIST_TTL = 300;
let live = null;
let liveInflight = null;
let memo = null;
let inflight = null;
const reported = /* @__PURE__ */ new Map();
function safeList(v) {
  return Array.isArray(v) ? v : [];
}
function sanitizeCategories(raw) {
  const out = [];
  for (const c of safeList(raw)) {
    if (!c || typeof c.name !== "string" || !c.name) continue;
    const pick = (field, minLen) => safeList(c[field]).filter((e) => typeof e === "string" && e.length >= minLen && e !== "/");
    const cat = { name: c.name, prefixes: pick("prefixes", MIN_PATTERN_LEN), contains: pick("contains", MIN_PATTERN_LEN), segments: pick("segments", 1), exclude: pick("exclude", 1) };
    if (cat.prefixes.length || cat.contains.length || cat.segments.length) out.push(cat);
  }
  return out;
}
function matchProbe(pathname, categories) {
  if (!pathname || !Array.isArray(categories) || categories.length === 0) return null;
  const raw = pathname.toLowerCase().replace(/\/{2,}/g, "/");
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw).toLowerCase();
  } catch {
  }
  for (const p of decoded === raw ? [raw] : [raw, decoded]) {
    const hit = matchOne(p, categories);
    if (hit) return hit;
  }
  return null;
}
function matchOne(p, categories) {
  const segs = p.split("/");
  for (const c of categories) {
    if (!c || typeof c.name !== "string") continue;
    if (safeList(c.exclude).some((ex) => ex && segs.includes(ex))) continue;
    for (const pre of safeList(c.prefixes)) {
      if (pre && pre.length >= MIN_PATTERN_LEN && p.startsWith(pre)) return c.name;
    }
    for (const sub of safeList(c.contains)) {
      if (sub && sub.length >= MIN_PATTERN_LEN && p.includes(sub)) return c.name;
    }
    for (const s of safeList(c.segments)) {
      if (!s) continue;
      for (const seg of segs) {
        if (seg === s || seg.startsWith(s + ".")) return c.name;
      }
    }
  }
  return null;
}
async function getProbeList(cfg, ctx, now = Date.now()) {
  if (memo && memo.site === cfg.siteId && now < memo.until) return memo.list;
  const cacheKey = new Request(`https://px-probes.invalid/${encodeURIComponent(cfg.siteId)}/list`);
  try {
    const hit = await caches.default.match(cacheKey);
    if (hit) {
      const cached = await hit.json();
      const list = cached ? { mode: cached.mode === "block" || cached.mode === "monitor" ? cached.mode : "off", categories: sanitizeCategories(cached.categories) } : null;
      memo = { site: cfg.siteId, until: now + MEMO_MS, list };
      return list;
    }
  } catch {
  }
  if (!inflight) {
    inflight = refresh(cfg, ctx, cacheKey, now).finally(() => {
      inflight = null;
    });
    ctx.waitUntil(inflight);
  }
  return memo && memo.site === cfg.siteId ? memo.list : null;
}
async function refresh(cfg, ctx, cacheKey, now) {
  try {
    const res = await fetch(`${cfg.base}/api/v1/guard/probe-paths?site_id=${encodeURIComponent(cfg.siteId)}`, { headers: { "x-api-key": cfg.apiKey }, signal: AbortSignal.timeout(cfg.timeoutMs) });
    if (!res.ok) {
      console.log(`px: probe-paths status=${res.status}; no probe matching for now`);
      memo = { site: cfg.siteId, until: now + RETRY_MS, list: null };
      return;
    }
    const d = await res.json();
    const list = { mode: d && (d.mode === "block" || d.mode === "monitor") ? d.mode : "off", categories: sanitizeCategories(d && d.categories) };
    const ttl = Math.max(60, Math.min(MAX_LIST_TTL, parseInt(d && d.expires_in, 10) || 3600));
    await caches.default.put(cacheKey, new Response(JSON.stringify(list), { headers: { "content-type": "application/json", "cache-control": `max-age=${ttl}` } }));
    memo = { site: cfg.siteId, until: now + Math.min(ttl * 1e3, MEMO_MS), list };
  } catch (err) {
    console.log(`px: probe-paths failed (${err}); no probe matching for now`);
    memo = { site: cfg.siteId, until: now + RETRY_MS, list: null };
  }
}
function reportProbe(cfg, ctx, ip, category, now = Date.now()) {
  const k = `${ip}|${category}`;
  const last = reported.get(k);
  if (last !== void 0 && now - last < REPORT_EVERY_MS) return false;
  if (reported.size >= REPORT_MEMO_MAX) reported.clear();
  reported.set(k, now);
  ctx.waitUntil(fetch(`${cfg.base}/api/v1/guard/probe-hit`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey }, body: JSON.stringify({ site_id: cfg.siteId, ip, category }), signal: AbortSignal.timeout(cfg.timeoutMs) }).catch(() => {
  }));
  return true;
}
async function confirmProbeBlock(cfg, ctx, ip, category, now = Date.now()) {
  if (live && live.site === cfg.siteId && now - live.at < LIVE_MODE_MS) {
    reportProbe(cfg, ctx, ip, category, now);
    return live.mode === "block";
  }
  if (liveInflight) {
    reportProbe(cfg, ctx, ip, category, now);
    return await liveInflight === "block";
  }
  liveInflight = askLiveMode(cfg, ctx, ip, category, now).finally(() => {
    liveInflight = null;
  });
  return await liveInflight === "block";
}
async function askLiveMode(cfg, ctx, ip, category, now) {
  const k = `${ip}|${category}`;
  if (reported.size >= REPORT_MEMO_MAX) reported.clear();
  reported.set(k, now);
  let mode = null;
  try {
    const res = await fetch(`${cfg.base}/api/v1/guard/probe-hit`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": cfg.apiKey }, body: JSON.stringify({ site_id: cfg.siteId, ip, category }), signal: AbortSignal.timeout(cfg.timeoutMs) });
    const h = (res.headers.get("x-px-probe-mode") || "").toLowerCase();
    if (h === "block" || h === "monitor" || h === "off") mode = h;
    if (res.body) res.body.cancel().catch(() => {
    });
  } catch {
  }
  live = { site: cfg.siteId, mode: mode || "block", at: now };
  if (mode && mode !== "block") ctx.waitUntil(demoteCachedList(cfg, mode, now));
  return live.mode;
}
async function demoteCachedList(cfg, mode, now) {
  try {
    if (memo && memo.site === cfg.siteId && memo.list) {
      memo = { ...memo, list: { ...memo.list, mode } };
    }
    const cacheKey = new Request(`https://px-probes.invalid/${encodeURIComponent(cfg.siteId)}/list`);
    const hit = await caches.default.match(cacheKey);
    const cached = hit ? await hit.json() : null;
    const source = cached && cached.categories ? cached.categories : memo && memo.site === cfg.siteId && memo.list ? memo.list.categories : null;
    const categories = sanitizeCategories(source);
    if (!categories.length) return;
    await caches.default.put(cacheKey, new Response(JSON.stringify({ mode, categories }), { headers: { "content-type": "application/json", "cache-control": `max-age=${DEMOTED_LIST_TTL}` } }));
  } catch {
  }
}
function probeRefusal() {
  return new Response("Not found.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": NO_STORE } });
}
function _resetProbeState() {
  memo = null;
  inflight = null;
  live = null;
  liveInflight = null;
  reported.clear();
}
export {
  _resetProbeState,
  confirmProbeBlock,
  getProbeList,
  matchProbe,
  probeRefusal,
  reportProbe,
  sanitizeCategories
};
