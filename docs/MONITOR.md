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
`allowed_cert_issuers`, `subdomains`, `max_resources`.

Offline intel directory: OSV records as OSV.dev publishes them (unzip
`osv-vulnerabilities/npm/all.zip`, or a clone of `github/advisory-database`, whose files are OSV
records), optionally `known_exploited_vulnerabilities.json` (CISA KEV) and `epss.csv` (FIRST EPSS)
at the top level. An empty or unreadable intel source is an error, never "no vulnerabilities".

## What the usual tools cover vs. what this does

| Area | Usual monitors | Castle Gate monitor |
|---|---|---|
| Uptime / TLS | up/down, expiry at N days | 30/14/7-day/expired tiers for leaf **and intermediates**, key size, signature algorithm (DER-parsed), fingerprint + SPKI pin vs baseline (renewal vs new key vs new issuer), CAA-consistency of the new issuer |
| Headers (Observatory / securityheaders) | a grade | structured **policy diff** vs signed baseline: every CSP directive/source, HSTS max-age/flags, XFO, Referrer-Policy, Permissions-Policy allowlists, COOP/COEP/CORP, CORS, cookie Secure/HttpOnly/SameSite, version disclosure; weakening ⇒ alert, strengthening ⇒ info; CQS SEC-0x verdicts re-evaluated with the same validators as `scan --live` |
| Change / defacement | page hash or screenshot diff | normalized DOM hash (nonces, CSRF tokens, timestamps, custom patterns removed), text-shingle similarity + title + markers ⇒ defacement score 0–100 |
| Client-side / Magecart (PCI DSS 4.0.1 6.4.3, 11.6.1) | script list | script inventory with justifications, new third-party origins, new inline scripts (CSP-style hashes), inline handlers / `javascript:` URLs, iframes, **form action origins (form-jacking)**, `<base href>`, meta refresh, SRI removed, **SRI verified by fetching and hashing** every script/stylesheet (first and third party), content pinning of un-SRI'd resources, mixed content |
| SEO spam | — | hidden links (inline styles, `hidden`, computed stylesheet `display:none`), casino/pharma/“slot gacor” keywords, new outbound domains |
| DNS | — / A record | A/AAAA/CNAME/NS/MX/SPF/DMARC/CAA (RFC 8659 tree climb) drift with per-record severity (NS change = hijack indicator, CAA/DMARC removal, SPF `+all`, DMARC downgrade); dangling CNAME to 30 takeover-prone providers + provider “unclaimed” body markers; DNSSEC reported UNEXECUTED (node:dns cannot validate) |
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
