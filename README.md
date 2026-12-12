# Predax Guard: the Cloudflare Worker

Predax Guard stops scraping on any website that runs behind Cloudflare. You don't write any code.

This Worker sits in front of your site. On every page view it asks predax.io what to do, then does it. **It makes no decisions itself.** All the rules, data and thresholds stay on predax.io, so this code is short and you can read all of it.

You need a Predax account and a site added under **Dashboard → Guard**. That page shows your **site key**. The key alone tells Predax which site the Worker protects.

---

## Install

### Deploy button (recommended)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Predax-io/predax-guard-worker)

1. Click the button and sign in to Cloudflare. Connect GitHub or GitLab when asked: Cloudflare copies this repository into your account. Then click **Deploy**.
2. Add your key. Cloudflare does not ask for it, and until it is in, the Worker lets every visitor through unchecked. Open **Workers & Pages → predax-guard-worker → Settings → Variables and Secrets → Add** (this section, not the one under **Build**), choose type **Secret**, name `PREDAX_API_KEY`, and paste your site key. Then click **Deploy**.
3. Add your route. In the same Worker open **Settings → Domains & Routes → Add → Route** and enter `yourdomain.com/*`. If your site also answers on www, add `www.yourdomain.com/*` as well. A `*.yourdomain.com/*` route does **not** cover `yourdomain.com` itself.
4. Visit your site once. Your Predax dashboard shows **Connected ✓**, or says what is wrong (no key, a key it does not accept, or a route that misses your main address).

### Command line

```
npm install
npx wrangler login
npx wrangler secret put PREDAX_API_KEY
npx wrangler deploy
```

Before you deploy, add your route in `wrangler.toml`, or save the `wrangler.toml` your Predax dashboard generates over it (it has your route filled in).

If you have **never deployed a Worker** on this Cloudflare account, open **Workers & Pages** in the Cloudflare dashboard once first. If you don't, Cloudflare refuses the first upload with `[code: 10063] You need a workers.dev subdomain`.

---

## What it does

- **Asks about page views only.** It never asks about your images, stylesheets or scripts. An answer is cached for up to a minute, and only for the exact same address and request headers.
- **Adds a tiny first-party script** to your pages. The script tells predax.io that a page was really displayed. It sets no cookie and sends no identifier and no URL.
- **Counts requests per address** in 10-minute windows: pages, static files, distinct paths. It sends numbers only.
- **Recognises requests for known attack paths** (for example `/.env`) from a list predax.io publishes. It reports the category, never the path.
- **Recognises you.** A one-time "trust this browser" link from your dashboard sets a signed cookie (`__Host-px_owner`), and your own browser is then never refused.
- **Keeps your key off your pages.** The script talks to your own domain, and the Worker adds the key on the server side.

## What it will never do

- **Take your site down.** Every error serves the page: a timeout, an error answer, a missing setting, an exception.
- **Refuse a visitor on its own.** Only an explicit answer from predax.io can refuse, and only when `DRY_RUN = "0"` here **and** blocking is switched on for your site on predax.io.
- **Send a URL to predax.io.** The Referer header is reduced to "there was one", and the counts are numbers only.

## Updates

Your dashboard says when a newer version is available.

- **Deploy button:** open your copy on GitHub and choose **Sync fork**. Cloudflare redeploys it by itself.
- **Command line:** download it again, copy only the new `src` folder over yours (keep your own `wrangler.toml`), and run `npx wrangler deploy`.

## Settings

Set these in the Cloudflare dashboard (**Settings → Variables and Secrets**). `keep_vars = true` in `wrangler.toml` means a redeploy never resets them. (Sites set up before December 2026 may have a `[vars]` section in their own `wrangler.toml`; values there win on every deploy, so change them there.)

| Variable | Default | Meaning |
|---|---|---|
| `PREDAX_API_KEY` | (secret) | Your site key. Missing means the Worker passes everything through. |
| `PREDAX_SITE_ID` | (optional secret) | Not needed: the key identifies the site. Installs from before version 2.1.0 have it; it still works. |
| `DRY_RUN` | `1` | `1` reports only. `0` refuses when predax.io says so. |
| `PX_UNGATED_PREFIXES` | empty | Paths that scripts call (API, webhooks) and that are never judged as visitors, e.g. `/api/,/webhooks/`. |
| `BEACON_ENABLED` | `1` | The render script. |
| `REPORT_ENABLED` | `1` | The 10-minute counts. |
| `PROBES_ENABLED` | `1` | Attack-path matching. |
| `TRAP_ENABLED` | `0` | One hidden link, disallowed in robots.txt. |

Licence: GNU GPL v2 or later (see LICENSE). Questions: support@predax.io
