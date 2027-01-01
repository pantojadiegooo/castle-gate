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
```

Common flags: `--ca <pem>` (added to the default trust), `--http-port`, `--dns-server <ip>`,
`--skip http|dns|ct|blocklist` (recorded as SKIPPED, never PASS), `--max-requests`, `--json`.

`monitor-config.json` (signed into the baseline): `max_pages`, `extra_paths`, `payment_paths`
(PCI scope: stricter severities), `volatile_patterns` (regexes normalized before hashing),
`csrf_field_names`, `script_justifications` (`{url-or-origin: why}` for the PCI 6.4.3 inventory),
`allowed_cert_issuers`, `subdomains`, `max_resources`, and the opt-in sensors below
(`tls_all_hosts`, `tls_each_ip`, `check_security_txt`, `check_exposed_files`; all `false` by default).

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
| Blocklists | — | pluggable Google Web Risk (commercial) / Safe Browsing v4; no key ⇒ UNEXECUTED, never PASS |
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
