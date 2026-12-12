/**
 * The request headers shown to predax.io. Referer is reduced to "1" (present),
 * values are cut to 256 characters, cookies and authorization never leave.
 */
const FORWARD_HEADERS = ["user-agent", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "accept-language", "accept", "referer", "sec-fetch-site", "cf-ipcountry", "x-forwarded-proto"];
function verdictHeaders(headers) {
  const out = {};
  for (const name of FORWARD_HEADERS) {
    const v = headers.get(name);
    if (!v) continue;
    if (name === "referer") out[name] = "1";
    else if (name === "sec-fetch-site") out[name] = oneOf(v, FETCH_SITES);
    else if (name === "x-forwarded-proto") out[name] = oneOf(v, PROTOS);
    else out[name] = v.slice(0, 256);
  }
  return out;
}
const FETCH_SITES = ["none", "same-origin", "same-site", "cross-site"];
const PROTOS = ["http", "https"];
function oneOf(value, allowed) {
  const v = value.trim().toLowerCase();
  return allowed.includes(v) ? v : "other";
}
export {
  FORWARD_HEADERS,
  verdictHeaders
};
