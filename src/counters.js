/**
 * Counts requests, pages and static files per address per 10-minute window.
 * Numbers only, never a URL.
 */
const ASSET_RE = /\.(css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|mp4|webm)$/i;
const ASSET_PREFIXES = ["/_next/", "/static/", "/assets/", "/fonts/"];
const WINDOW_SECONDS = 600;
const MAX_DISTINCT_PATHS = 512;
const MAX_PATH_CLASSES = 64;
function isAsset(path) {
  for (const p of ASSET_PREFIXES) if (path.startsWith(p)) return true;
  return ASSET_RE.test(path);
}
const HTML_TYPE_RE = /^\s*(text\/html|application\/xhtml\+xml|text\/x-component)\s*(;|$)/i;
function isCountable(path, contentType) {
  if (isAsset(path)) return true;
  return HTML_TYPE_RE.test(contentType || "");
}
function pathClass(path) {
  const seg = path.replace(/^\/+|\/+$/g, "").split("/", 1)[0].slice(0, 24);
  const cleaned = seg.replace(/[^a-zA-Z0-9_-]/g, "");
  return (cleaned || "root").toLowerCase();
}
function windowStart(nowMs) {
  const sec = Math.floor(nowMs / 1e3);
  return sec - sec % WINDOW_SECONDS;
}
class AddressCounter {
  constructor() {
    this.requests = 0;
    this.assets = 0;
    this.status4xx = 0;
    this.paths = /* @__PURE__ */ new Set();
    this.classes = /* @__PURE__ */ new Map();
    this.lastTsMs = 0;
    this.gapN = 0;
    this.gapSum = 0;
    this.gapSumSq = 0;
    this.lossy = false;
  }
  add(path, tsMs, status) {
    this.requests += 1;
    if (isAsset(path)) this.assets += 1;
    if (status >= 400 && status < 500) this.status4xx += 1;
    if (this.paths.size < MAX_DISTINCT_PATHS) this.paths.add(path);
    else if (!this.paths.has(path)) this.lossy = true;
    const cls = pathClass(path);
    if (this.classes.has(cls)) this.classes.set(cls, this.classes.get(cls) + 1);
    else if (this.classes.size < MAX_PATH_CLASSES) this.classes.set(cls, 1);
    else this.lossy = true;
    if (this.lastTsMs) {
      const gap = (tsMs - this.lastTsMs) / 1e3;
      if (gap > 0) {
        this.gapN += 1;
        this.gapSum += gap;
        this.gapSumSq += gap * gap;
      }
    }
    if (tsMs > this.lastTsMs) this.lastTsMs = tsMs;
  }
  interarrivalCv() {
    if (this.gapN < 2) return null;
    const mean = this.gapSum / this.gapN;
    if (!(mean > 0)) return null;
    const variance = Math.max(0, this.gapSumSq / this.gapN - mean * mean);
    const cv = Math.sqrt(variance) / mean;
    if (!Number.isFinite(cv)) return null;
    return Math.min(100, cv);
  }
  pathClassShare() {
    if (!this.requests) return null;
    let top = 0;
    for (const n of this.classes.values()) if (n > top) top = n;
    if (!top) return null;
    return Math.min(1, top / this.requests);
  }
  toJSON() {
    return { requests: this.requests, assets: this.assets, status4xx: this.status4xx, paths: [...this.paths], classes: [...this.classes], lastTsMs: this.lastTsMs, gapN: this.gapN, gapSum: this.gapSum, gapSumSq: this.gapSumSq, lossy: this.lossy };
  }
  static fromJSON(raw) {
    const c = new AddressCounter();
    if (!raw || typeof raw !== "object") return c;
    c.requests = Number(raw.requests) || 0;
    c.assets = Number(raw.assets) || 0;
    c.status4xx = Number(raw.status4xx) || 0;
    c.paths = new Set(Array.isArray(raw.paths) ? raw.paths : []);
    c.classes = new Map(Array.isArray(raw.classes) ? raw.classes : []);
    c.lastTsMs = Number(raw.lastTsMs) || 0;
    c.gapN = Number(raw.gapN) || 0;
    c.gapSum = Number(raw.gapSum) || 0;
    c.gapSumSq = Number(raw.gapSumSq) || 0;
    c.lossy = Boolean(raw.lossy);
    return c;
  }
  toObservation(ip, windowStartSec) {
    if (this.requests < 1) return null;
    const distinct = Math.min(this.paths.size, this.requests);
    const obs = { ip, window_start: new Date(windowStartSec * 1e3).toISOString(), window_seconds: WINDOW_SECONDS, requests_total: this.requests, distinct_urls: distinct, asset_requests: Math.min(this.assets, this.requests), status_4xx: Math.min(this.status4xx, this.requests), vantage: "edge_worker", lossy: this.lossy };
    const cv = this.interarrivalCv();
    if (cv !== null) obs.interarrival_cv = cv;
    const share = this.pathClassShare();
    if (share !== null) obs.path_class_share = share;
    return obs;
  }
}
function toObservations(counters, windowStartSec, limit) {
  const rows = [];
  for (const [ip, c] of counters) {
    const obs = c.toObservation(ip, windowStartSec);
    if (obs) rows.push(obs);
  }
  rows.sort((a, b) => b.requests_total - a.requests_total);
  return { sent: rows.slice(0, limit), dropped: Math.max(0, rows.length - limit) };
}
export {
  AddressCounter,
  MAX_DISTINCT_PATHS,
  MAX_PATH_CLASSES,
  WINDOW_SECONDS,
  isAsset,
  isCountable,
  pathClass,
  toObservations,
  windowStart
};
