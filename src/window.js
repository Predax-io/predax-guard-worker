/**
 * Durable Object that keeps the 10-minute counts and sends them to predax.io.
 */
import { AddressCounter, WINDOW_SECONDS, toObservations, windowStart } from "./counters.js";
const MAX_OBSERVATIONS = 100;
const MAX_ADDRESSES = 5e3;
const FLUSH_GRACE_MS = 3e4;
const MAX_FLUSH_ATTEMPTS = 2;
const PAGE = 1e3;
const DELETE_CHUNK = 128;
const COUNTER_PREFIX = "c:";
const SIZE_PREFIX = "n:";
const ATTEMPT_PREFIX = "t:";
class GuardWindow {
  static MAX_ADDRESSES = MAX_ADDRESSES;
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.cache = /* @__PURE__ */ new Map();
    this.counts = /* @__PURE__ */ new Map();
    this.alarmAt = 0;
  }
  async fetch(request) {
    let body;
    try {
      body = await request.json();
    } catch {
      return new Response("bad", { status: 400 });
    }
    const events = Array.isArray(body?.events) ? body.events : [];
    await this.record(events);
    await this.ensureAlarm();
    return new Response("ok");
  }
  async record(events) {
    const writes = {};
    const touchedWindows = /* @__PURE__ */ new Set();
    for (const ev of events) {
      const ip = typeof ev.ip === "string" ? ev.ip : "";
      const path = typeof ev.path === "string" ? ev.path : "";
      if (!ip || !path) continue;
      const tsMs = typeof ev.ts === "number" && ev.ts > 0 ? ev.ts : Date.now();
      const ws = windowStart(tsMs);
      const key = `${COUNTER_PREFIX}${ws}:${ip}`;
      let counter = this.cache.get(key);
      if (!counter) {
        const raw = await this.state.storage.get(key);
        if (raw) counter = AddressCounter.fromJSON(raw);
      }
      if (!counter) {
        const size = await this.windowSize(ws);
        if (size >= MAX_ADDRESSES) continue;
        counter = new AddressCounter();
        this.counts.set(ws, size + 1);
        touchedWindows.add(ws);
      }
      counter.add(path, tsMs, typeof ev.status === "number" ? ev.status : 0);
      this.cache.set(key, counter);
      writes[key] = counter.toJSON();
    }
    for (const ws of touchedWindows) {
      writes[`${SIZE_PREFIX}${ws}`] = this.counts.get(ws) || 0;
    }
    if (Object.keys(writes).length > 0) {
      await this.state.storage.put(writes);
    }
  }
  async windowSize(ws) {
    const cached = this.counts.get(ws);
    if (cached !== void 0) return cached;
    const stored = Number(await this.state.storage.get(`${SIZE_PREFIX}${ws}`)) || 0;
    this.counts.set(ws, stored);
    return stored;
  }
  async ensureAlarm() {
    const now = Date.now();
    if (this.alarmAt && this.alarmAt > now) return;
    const existing = await this.state.storage.getAlarm();
    if (existing && existing > now) {
      this.alarmAt = existing;
      return;
    }
    await this.state.storage.setAlarm(this.nextAlarmAt(now));
    this.alarmAt = this.nextAlarmAt(now);
  }
  nextAlarmAt(nowMs) {
    return (windowStart(nowMs) + WINDOW_SECONDS) * 1e3 + FLUSH_GRACE_MS;
  }
  async alarm() {
    const now = Date.now();
    const cutoff = windowStart(now);
    const windows = await this.closedWindows(cutoff);
    for (const ws of [...windows.keys()].sort((a, b) => a - b)) {
      const win = windows.get(ws);
      const ok = await this.flush(ws, win);
      const tries = (Number(await this.state.storage.get(`${ATTEMPT_PREFIX}${ws}`)) || 0) + 1;
      if (ok || tries >= MAX_FLUSH_ATTEMPTS) {
        await this.dropWindow(ws);
      } else {
        await this.state.storage.put({ [`${ATTEMPT_PREFIX}${ws}`]: tries });
      }
    }
    this.alarmAt = 0;
    if (await this.hasStoredWindow()) {
      const next = this.nextAlarmAt(Date.now());
      await this.state.storage.setAlarm(next);
      this.alarmAt = next;
    }
  }
  async closedWindows(cutoff) {
    const out = /* @__PURE__ */ new Map();
    let startAfter;
    for (; ; ) {
      const page = await this.state.storage.list({ prefix: COUNTER_PREFIX, limit: PAGE, ...startAfter === void 0 ? {} : { startAfter } });
      if (page.size === 0) break;
      for (const [key, raw] of page) {
        startAfter = key;
        const match = /^c:(\d+):(.+)$/.exec(key);
        if (!match) continue;
        const ws = Number(match[1]);
        if (ws >= cutoff) continue;
        if (!out.has(ws)) out.set(ws, /* @__PURE__ */ new Map());
        out.get(ws).set(match[2], AddressCounter.fromJSON(raw));
      }
      if (page.size < PAGE) break;
    }
    return out;
  }
  async hasStoredWindow() {
    const page = await this.state.storage.list({ prefix: COUNTER_PREFIX, limit: 1 });
    return page.size > 0;
  }
  async dropWindow(ws) {
    const keys = [];
    let startAfter;
    for (; ; ) {
      const page = await this.state.storage.list({ prefix: `${COUNTER_PREFIX}${ws}:`, limit: PAGE, ...startAfter === void 0 ? {} : { startAfter } });
      if (page.size === 0) break;
      for (const key of page.keys()) {
        keys.push(key);
        startAfter = key;
      }
      if (page.size < PAGE) break;
    }
    keys.push(`${SIZE_PREFIX}${ws}`, `${ATTEMPT_PREFIX}${ws}`);
    for (let i = 0; i < keys.length; i += DELETE_CHUNK) {
      await this.state.storage.delete(keys.slice(i, i + DELETE_CHUNK));
    }
    for (const key of [...this.cache.keys()]) {
      if (key.startsWith(`${COUNTER_PREFIX}${ws}:`)) this.cache.delete(key);
    }
    this.counts.delete(ws);
  }
  async flush(ws, win) {
    if (!win || win.size === 0) return true;
    const { sent, dropped } = toObservations(win, ws, MAX_OBSERVATIONS);
    if (sent.length === 0) return true;
    if (dropped > 0) {
      console.log(`px: window ${ws} had ${dropped} addresses over the batch cap`);
    }
    const base = (this.env.PREDAX_BASE || "https://predax.io").replace(/\/+$/, "");
    try {
      const res = await fetch(`${base}/api/v1/behaviour/observations`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": this.env.PREDAX_API_KEY || "" }, body: JSON.stringify({ schema: 1, observations: sent }) });
      if (res.status === 429 || res.status >= 500) {
        console.log(`px: ingest deferred status=${res.status} window=${ws}`);
        return false;
      }
      if (!res.ok) {
        console.log(`px: ingest rejected status=${res.status} window=${ws}`);
        return true;
      }
      return true;
    } catch (err) {
      console.log(`px: ingest failed window=${ws} err=${err}`);
      return false;
    }
  }
}
export {
  GuardWindow
};
