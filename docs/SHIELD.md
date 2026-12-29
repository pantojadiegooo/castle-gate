# Castle Shield — runtime protection for client sites

`castle-gate shield` protects a site that is **already published** (mostly static/hybrid Astro on
Vercel) against the people who scan it: honeypots catch reconnaissance, an engine decides on
**expiring** blocks and challenges, and bot / brute-force / credential-stuffing patterns are
detected. It complements the release gate (before deploy) and `castle-gate monitor` (site drift).

> Hard rules
> - **Monitor (dry run) is the default.** Every decision is computed, signed and logged, but marked
>   `enforced: false` until the operator sets `"mode": "enforce"` in `castle-shield.json` (or `--mode enforce`).
> - **Castle Gate never touches a platform.** No Vercel/Cloudflare API is called. Blocks are written to
>   `actions-latest.json`, `blocklist.json` and `firewall-rules.json` for the owner to review and apply.
> - **Every block expires** (24 h first honeypot offense, escalating ×3 per repeat, hard cap 7 days)
>   and has an explicit undo: `castle-gate shield unblock --ip <ip>`.

## Pieces

| Piece | File | What it does |
|---|---|---|
| Decision engine | `castle-gate/shield/engine.js` | Pure, deterministic: event + state → `ALLOW` / `CHALLENGE` / `BLOCK(ttl)` + reasons |
| Signal catalogue | `castle-gate/shield/signals.js` | Honeypot paths, probe patterns, scanner UAs, header anomalies |
| Vercel middleware generator | `castle-gate/shield/middleware-gen.js` | Dependency-free `middleware.js` + trap link/decoy snippet |
| Firewall rules generator | `castle-gate/shield/firewall-rules.js` | Vercel WAF custom-rule requests (generate only) |
| Node adapter + collector | `castle-gate/shield/node-adapter.js` | Self-hosted sites (in-process engine) and an event collector endpoint |
| Responder | `castle-gate/shield/responder.js` | `ingest` / `unblock` / `status`: signed state, incident log, alerts, actions |

## Commands

```sh
# 1. Generate the middleware and operator config for one site (writes 4 files; deploys nothing)
castle-gate shield middleware --site example.com --out shield/ [--login-path /api/login] \
  [--exclude-honeypot /wp-admin] [--extra-honeypot /old-admin]

# 2. Process collected events (exit 0 clean, 1 HIGH/CRITICAL, 2 MEDIUM/LOW, 3 CLI error)
CASTLE_SHIELD_SECRET=... castle-gate shield ingest --site example.com --events events/ \
  --state-dir state --key operator-private.pem --config shield/castle-shield.json [--json]

# 3. Vercel WAF rules for the current blocks + rate limits (generate only)
castle-gate shield firewall-rules --site example.com --out firewall-rules.json \
  --config shield/castle-shield.json --state-dir state --pubkey operator-public.pem

# 4. Undo
castle-gate shield unblock --site example.com --ip 203.0.113.7 --state-dir state \
  --key operator-private.pem --reason "cliente legítimo" [--pardon-hours 24]

# 5. Verify state + incident log and list active blocks
castle-gate shield status --site example.com --state-dir state --pubkey operator-public.pem
```

The per-site secret is read from an environment variable (`--secret-env NAME`, default
`CASTLE_SHIELD_SECRET`; `--previous-secret-env` accepts the old one during rotation). It is never a
command-line argument and never written into a generated file.

## Signals and default policy

| Signal | Verdict | TTL (first offense) |
|---|---|---|
| Honeypot path (`/wp-admin`, `/wp-login.php`, `/.env`, `/phpmyadmin`, `/.git/config`, `/xmlrpc.php`, `/admin.php`, … 30 paths) | BLOCK | 24 h |
| Hidden trap link (unique per site, `/_cg/t-<random>`) or decoy form field filled | BLOCK | 24 h |
| Offensive scanner UA (sqlmap, nikto, nuclei, masscan, zgrab, wpscan, gobuster, ffuf, dirbuster, …) | BLOCK | 1 h |
| ≥ 20 distinct not-found paths in 60 s (or ≥ 40 in 10 min) | BLOCK | 1 h |
| ≥ 5 distinct exploit-probe paths in 10 min (`*.php`, `.git/`, `*.sql`, traversal, …) | BLOCK | 6 h |
| ≥ 10 failed logins / 5 min from one IP → CHALLENGE; ≥ 20 → BLOCK | CHALLENGE → BLOCK | 15 min / 1 h |
| One IP fails on ≥ 5 distinct accounts in 10 min (credential stuffing) | BLOCK | 6 h |
| One account fails from ≥ 8 distinct IPs in 15 min (distributed attack) | CHALLENGE + HIGH alert | 15 min |
| ≥ 600 page requests / 60 s → CHALLENGE; ≥ 1500 → BLOCK | CHALLENGE / BLOCK | 15 min |
| Impossible browser headers (×3 in 10 min) **plus** a corroborating signal | CHALLENGE | 15 min |
| Generic library UA (curl, python-requests…), missing `Accept-Language` | score only, never acts alone | — |
| ≥ 5 blocked IPs in one /24 (/64) or ASN within an hour | alert only | — |

Repeat offenses within 30 days multiply the TTL by 3 (24 h → 72 h → 7 days cap).

## False-positive safeguards

1. **Monitor mode by default**; switching to enforce is an explicit operator change.
2. **Operator allowlist** (IPs/CIDRs, no broader than /8 or /16) is never challenged or blocked; the
   generated firewall rules put an allowlist `bypass` rule first.
3. **Verified crawlers only when the platform verified them** (`verified_bot: true`, set by the adapter
   only from a header the platform controls; configure `CASTLE_SHIELD_VERIFIED_BOT_HEADER/VALUE`). A
   `Googlebot` User-Agent alone is never trusted. The trap link is also `rel=nofollow`, off-screen,
   `aria-hidden`, not focusable, and disallowed in `robots.txt`, so polite crawlers never reach it.
4. **Non-public addresses are never blocked** (loopback, RFC 1918, link-local…): if every visitor
   looks like `10.0.0.1` the adapter is reading the proxy, not the client, and a block would hit
   everyone. An alert explains it. **CGNAT** (100.64/10, shared by many mobile users) is downgraded to
   CHALLENGE.
5. **Conservative thresholds with hard floors** (an operator can raise them, not lower them below a
   safe minimum); build assets never count toward rate or 404 scanning; broken images are ignored.
6. **Pardon after undo**: `unblock` resets offenses and, for 24 h, downgrades automatic BLOCKs to CHALLENGE.
7. **Circuit breaker**: more than `maxNewBlocksPerRun` (25) new blocks in one ingest are all held
   (not enforced) with a CRITICAL alert — that pattern is a misconfiguration or a distributed attack
   that needs a human.
8. **Network clusters never auto-block a network**; they alert.
9. **TTL on everything**, hard cap 7 days, enforced by the engine, the blocklist (`until` per entry)
   and the middleware (expired entries are ignored even if the list is old).

The test suite checks that 50 page views with 20 assets each over 5 minutes (plus broken images,
stale links and a privacy extension stripping `Accept-Language`) never produce a challenge or block.

## Vercel adapter

`shield middleware` writes:

- `middleware.js` — Routing Middleware using only `Request`/`Response`/`fetch`/Web Crypto (no npm
  package). Default export + `config.matcher` (build assets excluded). Honeypots and the trap link get
  a plain 404 page (nothing reveals the trap) and a signed event; scanner UAs and probe paths are
  reported and allowed through; blocked IPs get 403 **only** when the signed blocklist says
  `mode: "enforce"` and the entry has not expired. Helpers for the site's own code:
  `reportAuthFailure(request, account, context)`, `reportAuthSuccess(...)`,
  `checkDecoyField(formData, request, context)`. Accounts are HMAC-hashed before leaving the site.
- `castle-shield-snippet.html` — the hidden trap link (one per layout) and the decoy field (one per form).
- `robots-castle-shield.txt` — `Disallow: /_cg/`.
- `castle-shield.json` — the operator config (`mode`, `allowlist`, trap path, decoy field, login paths).
  Regenerating keeps the trap path, decoy field and the operator's choices.

Placement: plain/static projects use the file convention (`middleware.js` at the project root).
Astro with `@astrojs/vercel` builds its own middleware (Vercel documents that Astro does not use the
`proxy` property), so import `castleShield` from the generated file in `src/middleware.(js|ts)` and
return its response when it returns one, otherwise `next()`. Verify on a **preview** deployment first.

Environment (Vercel project settings): `CASTLE_SHIELD_SECRET` (≥ 32 chars, per site),
`CASTLE_SHIELD_COLLECTOR_URL` (optional; without it events go to the Vercel logs as
`castle-shield-event {…}` lines, which `ingest` reads directly from a log export or drain),
`CASTLE_SHIELD_BLOCKLIST_URL` (optional; where the owner publishes `blocklist.json`).

### Why the middleware fails OPEN (and the release gate fails closed)

The release gate decides whether *code ships*: when evidence is missing, waiting is cheap and
shipping something unverified is the risk, so it fails closed. The middleware decides whether *a
visitor gets the page*: if the blocklist endpoint is down, failing closed would turn a small outage of
a secondary system into a full outage of the client's site for everyone — exactly the denial of
service an attacker would want, triggerable by breaking one URL. The blocklist is also a
defense-in-depth layer: the primary enforcement is the Vercel Firewall rule, and honeypots keep
working without the list. So: list unreadable, forged or for another site → visitor allowed, the last
good list (whose entries still expire) is kept, and a `blocklist_unavailable` event is logged. The
visitor never waits for the list (it refreshes in the background every 60 s).

## Vercel Firewall rules (generate only)

`shield firewall-rules` writes request bodies for the documented REST endpoint
(`PATCH https://api.vercel.com/v1/security/firewall/config?projectId=…&teamId=…`, body
`{ "action": "rules.insert", "id": null, "value": { name, description, active, conditionGroup, action } }`):

1. allowlist `bypass` (`ip_address` `inc` list) — set it to priority 0 (`rules.priority`);
2. blocklist (`ip_address` `inc` the active blocks) — `deny` in enforce mode, `log` in monitor mode
   (Vercel recommends starting a rule with `log`);
3. login rate limit per `--login-path` (POST, `fixed_window`, keyed by IP, 20 per 300 s → 429);
4. site rate limit (1500 per 60 s per IP, `/_astro/` and `/_vercel/` excluded → 429).

The exact call the owner would approve, once per request in `requests[]`:

```sh
curl -X PATCH 'https://api.vercel.com/v1/security/firewall/config?projectId=<PROJECT_ID>&teamId=<TEAM_ID>' \
  -H "Authorization: Bearer $VERCEL_TOKEN" -H 'Content-Type: application/json' --data @request-body.json
```

Vercel custom rules have no per-IP expiry, so expiry works by regeneration: later runs send
`{ "action": "rules.update", "id": "<RULE_ID>", "value": … }` (expired IPs drop out), and
`{ "action": "rules.remove", "id": "<RULE_ID>", "value": null }` undoes a rule entirely. Honeypots are
deliberately not firewall rules: the middleware must see those requests to report them.

## Self-hosted Node sites

```js
const { createShield, createCollectorHandler } = require('@grupo-castillo/castle-gate/castle-gate/shield/node-adapter');
const shield = createShield({ site: 'example.com', secret: process.env.CASTLE_SHIELD_SECRET, config, trustProxyHops: 1, sink });
app.use(shield.middleware);                     // or http.createServer(shield.wrap(handler))
shield.recordAuthFailure(req, email);           // in the login handler
```

The engine runs in-process. In enforce mode: BLOCK → 403; CHALLENGE → 429 only on POSTs to login
paths (page views are never refused for a CHALLENGE). The client IP is the socket address unless the
operator declares trusted proxy hops (then the matching right-most `X-Forwarded-For` entry, never the
client-controlled left-most one). `createCollectorHandler({ site, secrets, outFile })` is a minimal
endpoint that verifies POSTed envelopes and appends them (with `received_at`) for `ingest`.

## Events, state and the incident log

- Event envelope: `{ v, kid, payload, sig }`, `sig = HMAC-SHA256(secret, "castle-shield/v1\n" + payload)`.
  `ingest` rejects bad HMACs (alert `shield.rejected_events`), unknown fields, other sites, events
  older than 24 h or more than 5 min in the future, and replayed ids. Events never contain query
  values, form contents, cookies or raw account names.
- State `state/shield/<host>/state.json` is Ed25519-signed; a tampered state stops every command
  (exit 1). Idle counters are forgotten after one hour.
- Incident log: one signed, hash-chained entry per `ingest`/`unblock` in the monitor history format
  (`state/streams/shield-<host>/`, verify with `castle-gate monitor verify` or `shield status`).
- Alerts use the monitor format (`castle-gate/monitor-alert/v1`, `auto_action: "none"`).

## Time to respond

Each incident records `event_at`, `decided_at`, `alert_written_at`, `time_to_respond_ms` (event
timestamp → decision and alert/actions files written) and `pipeline_ms`; each run records p50/p95/max
against the 5 s target (`response_time.met`). The engine itself decides in microseconds; end-to-end
time in production is dominated by how often `ingest` runs, so to stay under 5 s run it on each
collector batch (not on a daily cron).

## What deploying it requires (owner approval)

1. Generate a per-site secret and set `CASTLE_SHIELD_SECRET` in the Vercel project (Production + Preview).
2. Add `middleware.js` (or the Astro wrapper), the trap link, decoy fields and robots line to the
   site repository, through the normal Castle Gate release gate, and check a preview deployment.
3. Decide where events go (collector URL or log drain) and where `blocklist.json` is published.
4. Run in monitor mode for some days, review the incidents, add office/CI IPs to the allowlist.
5. Only then switch `mode` to `enforce` and apply the generated firewall requests with a Vercel token
   — each of those steps is the owner's decision; Castle Gate prepares them and stops.
