# Castle Gate Monitor — continuous production monitoring

`castle-gate monitor` watches a site that is **already published**, compares it with an
operator-approved, signed baseline, keeps a signed hash-chained history of every observation, and
raises alerts. It also watches the npm packages the site ships for **newly published**
vulnerabilities and can **prepare** (never ship) the library update.

> Hard rule: no monitor command deploys, rolls back, pushes, merges or opens a PR. Every alert
> carries `"auto_action": "none"`. Remediation creates a *local* branch for the owner to review;
> publishing it as a draft PR is a separate step that the owner approves.

## Commands

```sh
# 1. Approve the current state (TLS must validate; the baseline is signed with the operator key)
castle-gate monitor baseline --site-url https://example.com --key operator-private.pem --out baseline.json \
  [--config monitor-config.json] [--subdomain docs.example.com]...

# 2. Daily run (exit 0 clean, 1 HIGH/CRITICAL open, 2 MEDIUM/LOW, 3 CLI error)
castle-gate monitor run --site-url https://example.com --baseline baseline.json --state-dir state \
  --key operator-private.pem [--sbom package-lock.json --offline-intel intel/] \
  [--ct crtsh | --ct-fixture ct.json] [--blocklist-fixture bl.json] \
  [--notify-webhook https://hooks.example.com/x [--notify-min-severity HIGH]] [--alerts-out alerts.json]

# 3. Vulnerability watch only (same signed history when --site-url is the same)
castle-gate monitor vulns --sbom package-lock.json|bom.cdx.json --intel intel/|osv-api \
  --state-dir state --key operator-private.pem [--site-url https://example.com] [--kev kev.json] [--epss epss.csv]

# 4. Verify the history (tampering, gaps, reordering, truncation, wrong key)
castle-gate monitor verify --state-dir state --pubkey operator-public.pem [--expect-head <sha256>]

# 5. Prepare the fix for one advisory in a local clone (plan mode unless --allow-npm)
castle-gate monitor remediate --repo ../site-clone --advisory CVE-2026-2000 --intel intel/ --level C4 [--out dir] [--allow-npm]

# 6. Verify backups listed in an operator manifest (local files only; see "Backup verification")
castle-gate monitor backups --manifest backups.json [--manifest-pubkey operator-public.pem] \
  [--state-dir state --key operator-private.pem [--stream backups]] [--alerts-out backup-alerts.json]
```

Common flags: `--ca <pem>` (added to the default trust), `--http-port`, `--dns-server <ip>`,
`--skip http|dns|ct|blocklist` (recorded as SKIPPED, never PASS), `--max-requests`, `--json`.

`monitor-config.json` (signed into the baseline): `max_pages`, `extra_paths`, `payment_paths`
(PCI scope: stricter severities), `volatile_patterns` (regexes normalized before hashing),
`csrf_field_names`, `script_justifications` (`{url-or-origin: why}` for the PCI 6.4.3 inventory),
`allowed_cert_issuers`, `subdomains`, `max_resources`, and the opt-in sensors below
(`tls_all_hosts`, `tls_each_ip`, `check_security_txt`, `check_exposed_files`; all `false` by default)
and guard modules (`hash_third_party_scripts`, `expected_rotation`, `check_urlhaus`,
`check_lookalikes`, `lookalike_*`, `check_breaches`, `authorized_breach_domains`; all off by default).

Offline intel directory: OSV records as OSV.dev publishes them (unzip
`osv-vulnerabilities/npm/all.zip`, or a clone of `github/advisory-database`, whose files are OSV
records), optionally `known_exploited_vulnerabilities.json` (CISA KEV) and `epss.csv` (FIRST EPSS)
at the top level. An empty or unreadable intel source is an error, never "no vulnerabilities".

## Domain registration & e-mail security watch (`--rdap`)

"Alerta si cambian el DNS o el dominio del cliente". Opt-in on `monitor run`:

```sh
castle-gate monitor run ... --rdap [--rdap-domain cliente.com.mx] [--dkim-selector s1]... [--rdap-accept]
castle-gate monitor run ... --rdap-fixture rdap-fixture.json ...      # offline / tests
```

- **RDAP** (RFC 9082/9083): the registry server is found in the IANA bootstrap file
  (`https://data.iana.org/rdap/dns.json`, RFC 9224; `.mx`, `.lat`, `.com`, … whatever IANA lists).
  Recorded: registrar + IANA registrar id, EPP status codes (RFC 8056 mapping), name servers,
  DNSSEC (`delegationSigned` + DS set), creation / expiry / last-changed dates and, for
  registrant/admin/tech contacts the registry does not redact, a SHA-256 **fingerprint** plus
  organisation/country (never names, e-mails or phones). A TLD without RDAP is UNEXECUTED.
- **E-mail security records**: MX, SPF, DMARC, DKIM (`--dkim-selector`, max 10), MTA-STS TXT and
  policy mode (`https://mta-sts.<domain>/.well-known/mta-sts.txt`), TLS-RPT.
- `--rdap-domain` defaults to the registrable domain of `--site-url` (knows `com.mx`, `org.mx`,
  `gob.mx`, `co.uk`, …); pass it explicitly when in doubt.
- **Reference state**: the newest verified history entry whose domain observation is `accepted`.
  The first one is accepted on first use (TOFU, written in the entry); later ones only when they
  show no drift, or with `--rdap-accept` after the operator confirms a change was theirs. Drift
  therefore keeps alerting every run until a human acknowledges it.

| Alert type | Severity |
|---|---|
| `domain-registrar-changed` (name / IANA id) | CRITICAL |
| `domain-transfer-lock-removed` (client/serverTransferProhibited gone) | CRITICAL |
| `domain-nameservers-changed` | CRITICAL |
| `domain-status-danger` (pendingTransfer, pendingDelete, redemptionPeriod, client/serverHold, inactive) | CRITICAL |
| `domain-expiry` ≤ 60 / 30 / 14 / 7 days / expired | LOW / MEDIUM / HIGH / CRITICAL / CRITICAL |
| `domain-lock-removed` (update/delete prohibited gone), `domain-dnssec-disabled`, `domain-contact-changed` | HIGH |
| `mx-changed`; `email-security-drift`: SPF/DMARC/DKIM removed, SPF `+all`, DMARC → `p=none`, MTA-STS `enforce` → `testing/none` | HIGH |
| `email-security-drift` other changes, `domain-dnssec-ds-changed`, `domain-transfer-lock-absent` (posture: no lock, every run) | MEDIUM |
| TLS-RPT change; `monitoring-gap` (RDAP unreadable after it was observed) | LOW |
| `domain-renewed` | INFO |

The observation is stored as `observation.domain` (`castle-gate/domain-watch/v1`) in the signed
entry. Fixture format (`--rdap-fixture`): `{ "bootstrap": <IANA dns.json>, "rdap": { "<url>":
<RDAP domain> }, "dns": { "MX <name>": [...], "TXT <name>": [[...]] }, "mta_sts_policies":
{ "<domain>": "<policy text>" } }`. Response-time SLO and the client panel: docs/PANEL.md.

## Extra sensors

The sensors that add requests are **off by default**; turn them on in `monitor-config.json` (it is
signed into the baseline, so the baseline and every run use the same set). Every request they make
counts against the run's shared budget (`--max-requests`, default 45), per-request timeout and
total deadline, and runs after the pages and scripts, so the core observation is never starved.
A check that could not run (budget/deadline exhausted, network error, DNS skipped, TLS identity
of the site not validated) is written to `coverage.<sensor>` as `UNEXECUTED` or `PARTIAL` and
raises no alert: it never reads as a pass. Raise `--max-requests` (for example to 80) when you
enable all of them.

```json
{ "tls_all_hosts": true, "tls_each_ip": true, "check_security_txt": true, "check_exposed_files": true,
  "subdomains": ["tienda.cliente.com.mx"] }
```

### Certificates on every host and edge (`tls_all_hosts`, `tls_each_ip`)

- `tls_all_hosts`: one TLS handshake (SNI, no HTTP request) to the registrable domain, its `www.`
  variant and every `subdomains` entry (site host excluded, max 12). Per host:
  `tls-expiry` (same tiers as the main host, subject `host:<name>`), `tls-invalid` HIGH (chain does
  not validate), `tls-hostname-mismatch` HIGH (the certificate's SAN does not cover the name). A
  host serving the same certificate as the main host is not alerted twice for expiry; a name that
  does not resolve is N/A.
- `tls_each_ip`: one handshake per A/AAAA address of the site host taken from the DNS snapshot
  (max 6), SNI = site host. `tls-edge-mismatch` HIGH when an edge serves a different leaf than the
  main one **and** it is expired, untrusted, does not cover the name, or comes from another issuer;
  `tls-expiry` per edge (subject `edge:<ip>`). A staggered renewal (different leaf, same issuer,
  valid) is only recorded. Needs DNS (`--skip dns` makes it UNEXECUTED).
- Expiry tiers for every certificate: 60 / 30 / 14 / 7 days / expired = LOW / MEDIUM / HIGH /
  CRITICAL / CRITICAL (the 60-day LOW tier applies to the main host too).
- Revocation: the OCSP responder and CRL distribution point URLs of each certificate are recorded
  in the chain facts (`revocation`) as evidence. No OCSP or CRL request is ever made.

### Defacement extensions (always on: computed from the page already fetched)

Per page the observation keeps title, meta description, `og:title`, `og:image`, favicon, first
`<h1>`, visible text length (script/style excluded), a generic error/placeholder page marker,
`location` redirects written in inline scripts and plain-http media references.

| Alert | Severity | When |
|---|---|---|
| `page-blanked` | HIGH | visible text shrinks > 80 % (baseline ≥ 100 characters), the body becomes empty, or a generic error/placeholder page (`503 Service Unavailable`, `Account Suspended`, `Welcome to nginx!`, …) appears with a 2xx |
| `identity-changed` | MEDIUM, HIGH with defacement score ≥ 35 | title **and** h1 **and** og:title all change at once |
| `foreign-redirect` | CRITICAL | a monitored page now redirects to another registrable domain: meta refresh, a `location=`/`location.replace()` in an inline script, or an HTTP 3xx seen by the observer (www ↔ apex of the same domain is not foreign) |
| `favicon-changed` | LOW | the favicon URL changed |
| `defacement-marker` | CRITICAL | marker phrases, now also in Spanish and Portuguese: "hackeado/hackeada por", "este sitio ha sido hackeado", "este site foi hackeado", "site/sitio invadido por", "security breached by", "your site has been owned", a title/h1 that is only "Sitio hackeado"/"Hacked" |

Marker tradeoff: only the *signature* forms defacers write are matched ("… by/por <who>", "THIS
site has been hacked", a bare banner heading). Pages that talk *about* hacking ("How to know if
your site was hacked", "Qué hacer si tu sitio fue hackeado", "Sitio hackeado: guía") do not match;
"invadido por" only counts after sitio/site/sistema/servidor, so "el jardín fue invadido por
hormigas" stays quiet. The bare "hacked by" signature still matches inside prose; a marker alerts
only when it was absent from the baseline, and the text-similarity score still catches a
defacement with unusual wording.

### security.txt (`check_security_txt`, RFC 9116)

One GET of `/.well-known/security.txt` (same-host redirects only). It counts as published only if
the answer is not an HTML page (catch-all routes) and carries RFC 9116 fields. Stored: contacts,
Expires, PGP-signed or not, RFC problems, body SHA-256.

| Alert | Severity |
|---|---|
| `security-txt-missing` | INFO (posture); LOW if it was published at baseline |
| `security-txt-expired` (Expires in the past) | MEDIUM |
| `security-txt-expiring` (≤ 30 days) | LOW |
| `security-txt-changed` (Contact set differs from the baseline) | MEDIUM |

A network error, budget exhaustion or a 5xx is UNEXECUTED, not "missing".

### Exposed sensitive files (`check_exposed_files`)

One GET each (no redirect followed) of `/.env`, `/.git/HEAD`, `/.aws/credentials`,
`/wp-config.php.bak`, `/.svn/entries`, `/backup.zip`, `/phpinfo.php`, `/server-status`, `/.DS_Store`
and `<script>.map` for up to 3 same-origin scripts in the DOM. `exposed-file` is raised **only when
the body matches a content signature** for that file type (`KEY=VALUE` lines for `.env`,
`ref: refs/…` for `.git/HEAD`, `PK\x03\x04` for zip, a v3 source-map JSON, …; the `.env`, `.git/HEAD`,
zip, `.DS_Store` and server-status signatures are Castle Hunter's own). A 200 status alone never
alerts (single-page apps answer 200 for every path). The body is never stored: only path, status,
length, SHA-256 of the first 4 KB and the signature name. Severity follows what the file gives
away: CRITICAL for `.env`, `.git`, `.svn`, AWS credentials, `wp-config` backups and archives; HIGH
`phpinfo`; MEDIUM `server-status` and source maps; LOW `.DS_Store`.

### Mixed content and cookie flags (always on: no extra request)

- `mixed-content`: an https page that frames (`iframe`/`embed`/`object`) or posts a form to plain
  `http://` ⇒ HIGH; `img`/`audio`/`video`/`source` over http ⇒ MEDIUM. Scripts and stylesheets over
  http were already alerted HIGH from the resource list.
- `cookie-insecure` MEDIUM: a cookie set by the home response without `Secure` (https), a
  session-looking cookie (`sess`, `sid`, `auth`, `token`, `jwt`, `login`, `remember`) without
  `HttpOnly`, or any cookie without `SameSite`. Only cookie names and flags are stored, never values.

CQS mapping (a CQS regression explained by these alerts is not re-reported): `tls-hostname-mismatch`,
`tls-edge-mismatch` → SEC-01.1; `cookie-insecure` → SEC-04.3; `exposed-file` → SEC-05.1.

## Guard modules

Six guards on top of the daily monitor. Every one that makes a network request is **off by default**
(a `false` flag in the signed monitor config, or an env key that is not set), bounded (timeouts,
caps, the run's shared request budget or its own lookup cap) and **fail-closed**: a check that could
not run is recorded as `UNEXECUTED` or `PARTIAL` with its reason, never as a pass and never as
silence. API keys are read from the environment only and are never written to the observation, the
history, an alert or a log.

```json
{ "hash_third_party_scripts": true, "expected_rotation": { "https://widget.vendor.example": "vendor ships daily builds" },
  "check_urlhaus": true,
  "check_lookalikes": true, "lookalike_max_lookups": 60, "lookalike_allowlist": ["cliente-mx.com"],
  "check_breaches": true, "authorized_breach_domains": ["cliente.com.mx"] }
```

### 1. E-mail authentication grading (part of `--rdap`)

Extends the domain watch's e-mail snapshot (`castle-gate/monitor/email-auth.js`). No new flag:
it runs whenever `--rdap` / `--rdap-fixture` runs. Extra network: at most 15 TXT lookups to follow
SPF `include:` / `redirect=` through the same resolver.

Stored in `observation.domain.email`: `spf_analysis` (`count` of DNS-querying terms, `exceeded`,
`complete`, `unresolved` include targets, `queries`) and `grade` (`score` 0-100, letter `grade`,
per-check `checks`, `findings` with check/severity/detail, `strength` summary). Never stored: the
DMARC report addresses (only whether `rua` exists).

| Alert | Severity | When |
|---|---|---|
| `email-spf-weak` | HIGH | SPF ends in `+all` or `?all`, or has no `all` at all |
| `email-spf-weak` | MEDIUM | no SPF; more than one SPF record (RFC 7208 §4.5 permerror); more than 10 DNS lookups (RFC 7208 §4.6.4) |
| `email-dmarc-weak` | HIGH / MEDIUM / LOW | missing (HIGH); `p=none`, several records, no valid `p`, `sp=none` under a stronger `p` (MEDIUM); `pct` < 100, no `rua`, `sp=quarantine` under `p=reject` (LOW) |
| `email-dkim-missing` | MEDIUM | none of the `--dkim-selector` selectors has a key. **No selector configured ⇒ `UNEXECUTED`** (selectors cannot be listed from DNS, so absence is never claimed) |
| `email-transport-posture` | LOW | the domain has MX but no MTA-STS, MTA-STS not in `enforce`, or no TLS-RPT |
| `email-null-mail-recommended` | LOW | no MX and SPF authorizes nobody: one recommendation to publish `v=spf1 -all` + `v=DMARC1; p=reject` (and optionally null MX, RFC 7505) instead of a pile of SPF/DMARC alerts; a parked domain already locked that way is quiet |
| `email-auth-weakened` | HIGH (drift) | SPF's `all` qualifier, DMARC `p`, effective `sp` or `pct` is weaker than in the accepted reference (e.g. `reject` → `none`, `-all` → `~all`). Keeps alerting until `--rdap-accept` |

`~all` is recorded as an INFO finding in the grade (posture, not an alert). A record that could not
be read (DNS error) makes its check `UNEXECUTED`. Posture alerts repeat every run with the same
dedup key (status `ongoing`). DKIM removal and MTA-STS downgrade remain `email-security-drift` HIGH
(existing).

### 2. Look-alike / phishing domains (`check_lookalikes`)

`castle-gate/monitor/lookalikes.js`, an original permutation engine: omission, repetition,
transposition, QWERTY adjacent keys, ASCII homoglyphs (`0/o`, `1/l`, `rn/m`, …), IDN confusables
(Cyrillic/Greek/accented letters, converted to punycode with Node's `url.domainToASCII`),
hyphenation, vowel swap, TLD swaps (`com net org mx com.mx lat co io info online site shop app xyz`),
brand-keyword combos (`brand-login.com`, `pago-brand.com`, …) and bitsquatting. At most **300
candidates**, round-robin across techniques.

- Protected domain: `lookalike_domain`, or the registrable domain of the site host.
- DNS through the run's resolver (`--dns-server`; `--skip dns` ⇒ `UNEXECUTED`). **`lookalike_max_lookups`
  (default 60, max 400) DNS queries per run**: an unregistered candidate costs one NS query, a
  registered one up to four (NS, A, AAAA, MX). A rotating `cursor` in the observation makes the next
  run continue where this one stopped (`PARTIAL` with the reason until the whole list was checked).
- Certificate Transparency: when `--ct crtsh` / `--ct-fixture` is set, the same CT provider is asked
  for `%brand%` and matching names of other registrable domains are checked first.
- `lookalike_fetch_pages` (off): one bounded GET (no redirects, 8 s, 256 KB, max 5 per run) of the
  home page of a live look-alike to look for the brand name.
- `lookalike_allowlist`: the owner's defensive registrations; never queried, never alerted.

| Alert | Severity |
|---|---|
| `lookalike-domain`: registered and has MX, or serves a page containing the brand | HIGH |
| `lookalike-domain`: registered and resolves (A/AAAA) | MEDIUM |

Registered with NS only (parked) is recorded, not alerted. Only **new** look-alikes alert: the
observation keeps `known` signatures (`domain|mx|brand|a`), so a known one alerts again only when it
gains mail or a branded page. Stored: `observation.lookalikes` (`castle-gate/lookalikes/v1`) with
candidate counts, lookups used, cursor, CT status and, for live look-alikes only, up to 4 A/AAAA
addresses and 4 MX hosts.

### 3. Blocklists with daily review

The blocklist check now sends **the home page, every watched page, the apex and its `www.`** (max 20
URLs) to **every** configured provider and records each provider's own status in
`observation.blocklist.providers[]` (`OBSERVED` / `UNEXECUTED` + reason). The overall status is
`PARTIAL` when one provider ran and another could not.

| Provider | How it is enabled | Notes |
|---|---|---|
| Google Web Risk (`uris:search`) | env `CASTLE_GATE_WEB_RISK_API_KEY` | **Commercial use** requires Web Risk (paid Google Cloud API). Max 10 URLs per run. |
| Google Safe Browsing v4 Lookup | env `CASTLE_GATE_SAFE_BROWSING_API_KEY` (used only when no Web Risk key) | Google's Safe Browsing Lookup API terms are **non-commercial**; a paying client's monitoring must use Web Risk. |
| abuse.ch URLhaus | config `check_urlhaus: true` **and** env `CASTLE_GATE_URLHAUS_AUTH_KEY` | URLhaus requires an `Auth-Key` header. The online transport is **not implemented yet** (TODO in `providers.js`): nothing in this repository pins the exact endpoint/answer shape and Castle Gate does not guess a third-party API, so until it is added the provider is recorded `UNEXECUTED` with that reason. Tests use the fixture transport. Check abuse.ch's terms for commercial use. |
| fixture | `--blocklist-fixture <file>` | offline / tests |

| Alert | Severity |
|---|---|
| `blocklisted` (one alert per URL, listing every provider that lists it) | CRITICAL |
| `blocklist-cleared`: a URL listed in the previous verified run (or at baseline) is no longer listed by a provider that **ran** and checked it this time | INFO |

An `UNEXECUTED` provider never clears a listing.

### 4. Third-party script content (`hash_third_party_scripts`)

Extends the existing resource pass (no second fetcher): up to **10 third-party scripts** get their
own allowance (so `max_resources` cannot starve them), each body capped at **2 MB** (the live
sensor's limit; larger ⇒ not hashed, recorded), all inside the run's shared request budget and
deadline. Scripts are hashed, never executed. Stored: `observation.third_party_scripts`
(`src`, origin, pages, `sha256` and `sha384` in base64, bytes, error) and the same hashes in the
signed baseline. More scripts than the cap ⇒ `PARTIAL (10/N hashed)`.

| Alert | Severity |
|---|---|
| `third-party-script-changed`: content hash differs from the baseline | HIGH |
| … on a `payment_paths` page | CRITICAL |
| … and `expected_rotation` lists the script URL or its origin (`{ "<url-or-origin>": "why" }`) | LOW |

A script whose declared SRI still matches is skipped (the page change is alerted elsewhere). With
the flag on, third-party scripts are reported through this type instead of the generic
`resource-content-changed`, so the same change is never reported twice.

### 5. Breach exposure of the client's e-mail domains (`check_breaches`)

`castle-gate/monitor/breach-watch.js`. Provider interface
`{ name, domainSearch(domain) -> { breaches: [{ name, date, count }] } }`; online provider: Have I
Been Pwned API v3 domain search (`GET /api/v3/breacheddomain/{domain}`, header `hibp-api-key`).

- Enable with `check_breaches: true` **and** `authorized_breach_domains` (max 5) in the signed
  config. Any other domain is **refused** (`REFUSED`, nothing is queried). Key only from env
  `CASTLE_GATE_HIBP_API_KEY`; missing key, HTTP 401/403 (domain not verified in the HIBP dashboard
  for that key), 429 or any error ⇒ `UNEXECUTED`. HIBP requires a paid subscription and the owner
  must verify each domain in the HIBP dashboard; use is subject to HIBP's terms of use.
- Breach dates come from HIBP's public breach metadata (`/api/v3/breach/{name}`, max 25 lookups, no
  key sent); unknown ⇒ `null`.
- **What is stored**: per domain, per breach: name, date, number of affected accounts. **What is never
  stored, printed, alerted or shown**: any e-mail address or local part (alias). HIBP's answer maps
  aliases to breaches; it is converted to counts inside the provider and the aliases are dropped
  there. Breach names that do not look like breach names (e.g. contain `@`) are discarded.
- Alert `breach-exposure-new` HIGH for each breach not seen in any previous verified run, with the
  count only. The owner sees which accounts in the HIBP dashboard.

### 6. Backup verification (`monitor backups`)

`castle-gate/monitor/backup-check.js`. Manifest (`castle-gate/backup-manifest/v1`), optionally
signed with the operator key (`{ "manifest": {...}, "signature_base64", "key_id" }`, RFC 8785 +
Ed25519 like the baseline). With `--manifest-pubkey` the signature is mandatory (a missing or
invalid one exits 1).

```json
{ "schema": "castle-gate/backup-manifest/v1", "backups": [
  { "name": "sitio", "path": "respaldos/sitio.tar.gz", "kind": "tar.gz", "max_age_hours": 26,
    "sha256": "<64 hex>", "expected_files": ["public/index.html"] },
  { "name": "db", "path": "respaldos/db.sql.gz", "kind": "sql.gz", "max_age_hours": 26 } ] }
```

Kinds: `tar`, `tar.gz`/`tgz`, `zip`, `sqlite`, `sql`, `sql.gz`, `pg_dump-custom`, `json`. Paths are
relative to the manifest; symlinks are refused. Per backup: **exists**, **fresh** (mtime ≤
`max_age_hours`), **checksum** (`UNEXECUTED` without `sha256`), **restore test** in a throwaway temp
dir (always deleted):

- tar / tar.gz: built-in ustar reader (header checksums, pax `path`, GNU long names; links never
  created); zip: built-in central-directory reader (stored/deflate, CRC-32 and sizes verified;
  zip64 and encrypted entries ⇒ `PARTIAL`). No dependency was added: none of the existing ones
  reads tar or zip.
- Archive safety: absolute paths, drive letters and `..` segments (zip-slip) are rejected **before
  anything is written**; `max_extract_bytes` (default 512 MiB, hard 4 GiB) and `max_entries`
  (default 20 000) cap extraction; gzip/deflate output is capped by zlib `maxOutputLength`; a zip
  entry that inflates past its declared size is rejected.
- `expected_files` must exist after extraction; `expected_keys` for JSON.
- sqlite: no SQLite reader exists in the dependencies, so only the header (magic, page size, size
  multiple of the page size) ⇒ `PARTIAL` at best. `pg_dump-custom`: `PGDMP` magic ⇒ `PARTIAL`
  (pg_restore is never run). sql: PostgreSQL / MySQL / MariaDB header **and completion footer**.

Result per backup `PASS` / `FAIL` / `PARTIAL` / `UNEXECUTED` with reasons; with `--state-dir` and
`--key` the result is signed into the `backups` history stream (new/ongoing status from the
verified history, `--notify-webhook` works as for `run`). Exit code as for `run`.

| Alert | Severity |
|---|---|
| `backup-missing` | CRITICAL |
| `backup-corrupt` (checksum mismatch, bad header/CRC, truncated archive, below `min_bytes`) | CRITICAL |
| `backup-restore-failed` (zip-slip entry, bomb cap, missing expected file, SQL dump without footer) | CRITICAL |
| `backup-stale` | HIGH |

Future work (not implemented): S3 / GCS / Azure / SFTP sources (download to a temp dir, then the
same checks) and a real restore of SQLite / PostgreSQL dumps into a scratch database.

### CQS mapping

None of the new types is mapped in `CONTROL_COVERED_BY`: they do not explain a regression of the
live-site CQS controls (SEC-01.x / 02.x / 04.3 / 05.x) that the monitor re-evaluates, so mapping them
would only hide a real `cqs-control-regression`.

## What the usual tools cover vs. what this does

| Area | Usual monitors | Castle Gate monitor |
|---|---|---|
| Uptime / TLS | up/down, expiry at N days | 60/30/14/7-day/expired tiers for leaf **and intermediates** (opt-in: every watched hostname and every DNS edge), key size, signature algorithm (DER-parsed), fingerprint + SPKI pin vs baseline (renewal vs new key vs new issuer), CAA-consistency of the new issuer |
| Headers (Observatory / securityheaders) | a grade | structured **policy diff** vs signed baseline: every CSP directive/source, HSTS max-age/flags, XFO, Referrer-Policy, Permissions-Policy allowlists, COOP/COEP/CORP, CORS, cookie Secure/HttpOnly/SameSite, version disclosure; weakening ⇒ alert, strengthening ⇒ info; CQS SEC-0x verdicts re-evaluated with the same validators as `scan --live` |
| Change / defacement | page hash or screenshot diff | normalized DOM hash (nonces, CSRF tokens, timestamps, custom patterns removed), text-shingle similarity + title + markers ⇒ defacement score 0–100 |
| Client-side / Magecart (PCI DSS 4.0.1 6.4.3, 11.6.1) | script list | script inventory with justifications, new third-party origins, new inline scripts (CSP-style hashes), inline handlers / `javascript:` URLs, iframes, **form action origins (form-jacking)**, `<base href>`, meta refresh, SRI removed, **SRI verified by fetching and hashing** every script/stylesheet (first and third party), content pinning of un-SRI'd resources, mixed content |
| SEO spam | — | hidden links (inline styles, `hidden`, computed stylesheet `display:none`), casino/pharma/“slot gacor” keywords, new outbound domains |
| DNS | — / A record | registry RDAP (registrar, transfer lock, NS, DNSSEC, expiry 60/30/14/7, contacts) + MTA-STS/TLS-RPT/DKIM (`--rdap`); A/AAAA/CNAME/NS/MX/SPF/DMARC/CAA (RFC 8659 tree climb) drift with per-record severity (NS change = hijack indicator, CAA/DMARC removal, SPF `+all`, DMARC downgrade); dangling CNAME to 30 takeover-prone providers + provider “unclaimed” body markers; DNSSEC reported UNEXECUTED (node:dns cannot validate) |
| Certificate Transparency | email per new cert | pluggable (crt.sh or fixture): new certs from an unseen issuer ⇒ HIGH, from a CA **not authorized by CAA** ⇒ CRITICAL |
| Blocklists | — | home, watched pages, apex and www against every configured provider (Google Web Risk for commercial use / Safe Browsing v4, opt-in URLhaus), per-provider status, `blocklist-cleared`; no key ⇒ UNEXECUTED, never PASS |
| Look-alikes, breaches, backups | separate products | opt-in look-alike domains (300 permutations + CT, bounded DNS), breach exposure as counts only for authorized domains, backup freshness/checksum/restore test with zip-slip and bomb guards |
| Vulnerabilities | Dependabot-style per repo | matches what the **deployed** lockfile/SBOM ships; OSV range semantics; GHSA/CVE duplicates collapsed; NEW since last verified run; KEV-escalation detection; priority KEV > CVSS ≥ 9 > EPSS > CVSS; local remediation branch with minimal safe version (rejects fixes still hit by other advisories), gate scan, PR text |
| Evidence | logs | every run is an Ed25519-signed, RFC 8785-canonical, hash-chained entry; signed head with RFC 6962 Merkle root; verification detects edits, deletions, insertions, reordering, back-dating, tail truncation; alerts' `first_seen` comes from the verified history |

Known limits (stated, not hidden): a server-side observer cannot see scripts served selectively
to some browsers or executed only at runtime — PCI 11.6.1 also expects browser-side detection (CSP
`report-to`, a client-side monitor); restoring an old signed head together with a truncated file
can only be caught against an externally recorded head (`--expect-head`, or anchor the Merkle
root in a transparency log).

## Signed history format

`<state-dir>/streams/<host[_port]>/history.jsonl`, one line per run:

```json
{"entry":{"schema":"castle-gate/monitor-entry/v1","stream":"example.com","seq":3,
  "prev_entry_sha256":"<entry_sha256 of seq 2 | 64 zeros>","kind":"site-observation|vuln-watch",
  "recorded_at":"…","tool_version":"…","observation_sha256":"…","observation":{…},"alerts":[…],
  "signer":{"key_id":"ed25519:…","algorithm":"ed25519"}},
 "entry_sha256":"sha256(RFC8785(entry))","signature_base64":"Ed25519(RFC8785(entry))"}
```

`head.json` holds the signed `{stream, seq, entry_sha256, merkle_root, entries}`. A run verifies
the whole chain before appending and refuses (exit 1) to extend a broken one.

## Running it daily for real (owner decisions)

`docs/examples/castle-gate-monitor.yml` is an example only (manual dispatch, schedule commented
out, read-only permissions). To run it daily the owner has to approve: an operator Ed25519 key
stored as a repository secret, the baseline per site, where the signed history is persisted,
enabling the schedule, the online intel downloads (OSV, KEV, EPSS), and — optionally — a webhook,
CT lookups and a Web Risk key. Publishing a prepared remediation branch as a draft PR stays a
manual, owner-approved step.
