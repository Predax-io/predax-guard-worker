/**
 * Reads the Worker variables. Every default is the safe one.
 */
function readConfig(env) {
  const siteId = str(env.PREDAX_SITE_ID);
  const apiKey = str(env.PREDAX_API_KEY);
  let prefix = str(env.PX_PREFIX) || "/__px";
  if (!prefix.startsWith("/")) prefix = "/" + prefix;
  prefix = prefix.replace(/\/+$/, "");
  return { siteId, apiKey, base: (str(env.PREDAX_BASE) || "https://predax.io").replace(/\/+$/, ""), prefix, dryRun: bool(env.DRY_RUN, true, true, "DRY_RUN"), beacon: bool(env.BEACON_ENABLED, true, true, "BEACON_ENABLED"), trap: bool(env.TRAP_ENABLED, false, false, "TRAP_ENABLED"), report: bool(env.REPORT_ENABLED, true, true, "REPORT_ENABLED"), verdictTtl: int(env.VERDICT_TTL, 60, 0, 600), navReportEvery: int(env.PX_NAV_REPORT_EVERY, 20, 2, 200), timeoutMs: int(env.VERDICT_TIMEOUT_MS, 900, 100, 5e3), ungatedPrefixes: prefixes(env.PX_UNGATED_PREFIXES), probes: bool(env.PROBES_ENABLED, true, false, "PROBES_ENABLED"), ready: !!(siteId && apiKey) };
}
function str(v) {
  return typeof v === "string" ? v.trim() : "";
}
const warned = /* @__PURE__ */ new Set();
function warnOnce(msg) {
  if (warned.has(msg)) return;
  warned.add(msg);
  try {
    console.warn(`px: ${msg}`);
  } catch {
  }
}
function bool(v, dflt, safe = dflt, name = "flag") {
  if (v === true || v === false) return v;
  if (v === void 0 || v === null) return dflt;
  const s = (typeof v === "number" ? String(v) : str(v)).toLowerCase();
  if (s === "1" || s === "true" || s === "yes" || s === "on") return true;
  if (s === "0" || s === "false" || s === "no" || s === "off") return false;
  warnOnce(`${name}=${JSON.stringify(String(v)).slice(0, 40)} not understood; using ${safe}`);
  return safe;
}
function prefixes(v) {
  const out = [];
  for (const raw of str(v).split(",")) {
    const given = raw.trim();
    if (!given) continue;
    let p = given.startsWith("/") ? given : "/" + given;
    p = p.replace(/\*+$/, "");
    if (!p.endsWith("/")) p += "/";
    if (p === "/") {
      warnOnce(`PX_UNGATED_PREFIXES entry ${JSON.stringify(given)} would ungate the whole site; ignored`);
      continue;
    }
    if (p !== given) warnOnce(`PX_UNGATED_PREFIXES entry ${JSON.stringify(given)} read as ${JSON.stringify(p)}`);
    if (!out.includes(p)) out.push(p);
  }
  return out;
}
function int(v, dflt, min, max) {
  const n = typeof v === "number" ? v : parseInt(str(v), 10);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}
export {
  readConfig
};
