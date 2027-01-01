# Castle Gate client panel, dragon-guard identity, security.txt and response time

`castle-gate panel` builds a **static, self-contained dashboard per client** ("su sitio, su sello
y sus reportes"): Spanish, plain words, mobile first, OLED black with gold (`#c9a227`). Nothing
is deployed, uploaded or sent by the command; hosting is a separate, owner-approved step.

```sh
castle-gate panel build --clients clients.json --state-dir monitor-state/ --out panel-out/ \
  [--seal-dir seals/] [--reports-dir reports/] [--rotate-slugs] [--json]

castle-gate panel securitytxt --site https://cliente.mx --contact seguridad@grupocastillo.lat \
  --expires 180d --out security.txt [--policy https://…] [--encryption https://…] [--languages "es, en"]

castle-gate panel notice --site https://cliente.mx --authority https://seal.grupocastillo.lat --out aviso.html

castle-gate seal widget --authority https://seal.grupocastillo.lat --authority-key authority-public.pem \
  --out-dir widget/ --style guardian
```

Exit codes (`panel build`): 0 every block of every client verified; 1 panel written but at least
one block shows "No verificado" (listed in `operator-manifest.json`); 3 usage or input error.

## Inputs

`clients.json` (strict: unknown keys are rejected; key paths are relative to the file):

```json
{ "schema": "castle-gate/panel-clients/v1",
  "clients": [ { "id": "cerrajeria-milan", "name": "Cerrajería Milán", "site": "https://cerrajeriamilan.mx",
                 "monitor_key": "keys/monitor-public.pem", "seal_authority_key": "keys/authority-public.pem",
                 "report_key": "keys/report-public.pem",
                 "stream": "(optional, default: host of site)", "remediation_dir": "(optional)",
                 "time_zone": "(optional, default America/Mexico_City)" } ] }
```

- `--state-dir`: the monitor's signed state (`streams/<host>/history.jsonl`, and the optional shield
  stream `streams/shield-<host>/`).
- `--seal-dir`: what `seal issue --publish-dir` writes (`v1/<host>.json`).
- `--reports-dir`: `<dir>/<client id>/<YYYY-MM>.json` + `.html` (what `report monthly` writes).
- `remediation_dir`: folders with `remediation-plan.json` from `monitor remediate` (local, unsigned).

## Verification before rendering (fail closed)

| Block | Verified with | If it does not verify |
|---|---|---|
| Vigilancia, alertas, dominio, vulnerabilidades, tiempo de respuesta | `history.verifyStream` (Ed25519 signatures, hash chain, signed head + Merkle root) with the client's monitor key | "No verificado", no data from that history is shown |
| Sello | `verifySealStatement` with the seal authority key, bound to the exact origin, not expired | "No verificado" |
| Reportes | `verifyMonthlyReport` with the report key, same site, and the HTML twin must print the same payload SHA-256 | listed as "No verificado", not copied to the panel |

Remediation plans are unsigned: they are only shown next to a vulnerability that the verified
history reports, labelled "Corrección preparada: espera tu aprobación" and "plan sin firma".
A block that cannot be verified is never rendered green; the overall state is then `unverified`
(unless a verified block is already `critical`).

## Output

```
panel-out/
  operator-manifest.json        OPERATOR ONLY (mode 0600): client id -> slug. NEVER deploy it.
  public/                       the only folder to host
    index.html, robots.txt      empty landing (no client list), Disallow: /
    <slug>/index.html           the client's panel (works without JavaScript)
    <slug>/status.json          castle-gate/panel-status/v1 (below)
    <slug>/panel.js, panel.css  loaded with SRI (sha384)
    <slug>/reports/YYYY-MM.html|json   verified report + its signed twin
```

`<slug>` is 128 random bits in lower-case base32 (26 chars), kept between builds (from the
manifest) and replaced with `--rotate-slugs`; folders of slugs no longer assigned are deleted.

**Live**: `panel.js` fetches its own `status.json` every 60 s (same origin, `cache: no-store`,
`redirect: error`, paused while the tab is hidden), checks the schema and that it belongs to the
page's site, and updates the live fields with `textContent` only. If anything else changed it
shows "Hay novedades · Actualizar". The data is as fresh as the last build: schedule
`panel build` right after each `monitor run`.

**Page security**: CSP (meta) `default-src 'none'; script-src 'self'; style-src 'self';
img-src 'self'; connect-src 'self'; … require-trusted-types-for 'script'`, no inline script or
style, no third-party request, every value HTML-escaped, `noindex`, `no-referrer`.

## Hosting requirements (owner approval needed)

The static build has **no access control of its own**. Before any client sees it, the owner has
to approve where and how it is hosted:

1. **Authentication in front of `public/`** — e.g. Vercel Deployment Protection (Password
   Protection or Vercel Authentication/SSO) on a dedicated project, or short-lived signed URLs
   from an authenticating proxy. A random slug is defence in depth, not access control.
2. **Deploy only `public/`** — never `operator-manifest.json`.
3. **Response headers** that a `<meta>` cannot set, e.g. in `vercel.json`:
   `Content-Security-Policy` (same policy plus `frame-ancestors 'none'`),
   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
   `Cache-Control: no-store` for `status.json`, `Strict-Transport-Security`.
4. **Scheduling** (`monitor run` + `panel build`) and where the signed state lives.
5. Sharing each client's link with that client only (from the operator manifest).

## status.json (`castle-gate/panel-status/v1`)

| Field | Meaning |
|---|---|
| `client` | `{name, site, time_zone}` |
| `generated_at`, `poll_seconds` (60), `content_sha256` | build time; SHA-256 of the canonical document without `generated_at` |
| `overall` | `{level: ok\|attention\|critical\|unverified, label, text}` |
| `seal` | `{verified (true\|false\|null = none), state: PROTECTED\|ATTENTION\|SUSPENDED\|NOT_VERIFIED\|NONE, label, level, issued_at, expires_at, sequence, statement_sha256, key_id, verification_url, reasons[{code,text}], gate}` |
| `monitor` | `{verified, state: verified\|unverified\|missing, label, stream, key_id, entries, head_entry_sha256, merkle_root, last_check_at, tls_valid_to, tls_days_left, site_up, alerts: {counts{critical,high,medium,low}, open[{id,severity,severity_label,type,title,plain,doing,first_seen,status}]}, domain{name,observed,registrar,expires_at,days_left,transfer_lock,dnssec,nameservers,accepted}, vulnerabilities{verified,checked_at,open[{id,package,version,severity,summary,actively_exploited,fixed_versions,fix{state,label,target_version,branch,signed:false}}]}}` |
| `response_time` | see below, plus `verified`, `window_days` (30) |
| `releases` | `{latest_approved{level,commit,certificate_expires_at}, items[{decided_at,decision,decision_label,level,commit,certificate_verified,source_report}]}` |
| `reports` | `[{month,label,overall,overall_label,verified,payload_sha256,key_id,html,json}]` |

## Response-time SLO (detection → alert)

Computed by `castle-gate/monitor/slo.js` **only from verified signed history**:

- monitor (`kind: site-observation`): `detected_at = observation.site.finished_at`,
  `alerted_at = entry.recorded_at`; samples are runs that raised a NEW or ESCALATED non-INFO alert.
  Target: **< 60 s** once checks are scheduled.
- shield (`kind: shield-event`, stream `shield-<host>`, same signed format, monitor key):
  `detected_at = observation.detected_at` (`schema castle-gate/shield-event/v1`),
  `alerted_at = entry.recorded_at`. Target: **< 5 s**.

Fields (panel `response_time.monitor|shield` and monthly report `response_time.monitor|shield`):
`samples, p50_seconds, p95_seconds, max_seconds, target_seconds, met (p95 <= target; null without
samples), clock_skew_samples, window{from,to}`. Nearest-rank percentiles. The monthly report adds
them with `report monthly --monitor-state <dir> --monitor-key <monitor-public.pem>`; an
unverifiable history gives `{verified:false, errors}` and no numbers.

## "Guardia dragón" identity

`castle-gate/brand/guardian.js` — an original, hand-written geometric mark (shield + front-facing
dragon head whose back-swept horns break the shield; gold on black). One path list feeds the SVG
file, the seal widget (`--style guardian`: the expanded card with the mark and "Sitio vigilado
por Castle Gate", shown only for a verified statement), the panel header and the monthly report
header. Accessible: `role="img"`, `<title>`/`<desc>` via `aria-labelledby`; decorative uses are
`aria-hidden`. Animations respect `prefers-reduced-motion`.

`panel notice` writes a small "Sitio vigilado por Castle Gate" link to the public verification
page (`<authority>/v/<host>.html`): no script, no style attribute, inline SVG only, so it works
under a strict CSP. `panel securitytxt` writes an RFC 9116 file: `Contact` (required, from the
operator; e-mail, `mailto:`, `tel:` or `https:`), `Expires` (future, at most one year),
`Preferred-Languages`, `Canonical`, optional `Policy`/`Encryption`/`Acknowledgments`/`Hiring`.
Publish it at `https://<site>/.well-known/security.txt` (an owner-approved change to the client site).
