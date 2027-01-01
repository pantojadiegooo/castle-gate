# Castle Hunter — authorized, non-destructive attack-surface testing

`castle-gate hunter` looks at a client's **published** site the way an attacker would on a first
pass (exposed files, misconfigurations, inert-marker reflection, redirects, CORS, outdated
libraries, dangling DNS), records everything in a signed log, **prepares** config fixes on local
branches for the owner to approve, and turns each confirmed finding type into a proposed,
tighten-only policy lesson.

> Hard rules (enforced in code, covered by `tests/hunter.test.js`):
> - only hosts listed in a valid, unexpired **Scope of Engagement** signed by an operator key in the
>   trust ring, and only inside its time window;
> - only `GET`, `HEAD`, `OPTIONS`; no form submission, no login attempts, no write/delete payloads,
>   no denial-of-service; concurrency 1, rate-limited, request and time caps;
> - fixes are **local branches** with a no-push guard; nothing is pushed, merged or deployed;
> - a kill switch is checked before every request.

## 1. Authorization (Scope of Engagement)

The client signs an authorization (contract annex, e-signature, PDF — out of band). Castle Hunter
stores only its **SHA-256**. The operator then creates the signed scope:

```sh
castle-gate hunter authorize \
  --key operator-private.pem --trust-ring approver-trust-ring.json \
  --client "Cerrajería Ejemplo" --host www.example.com --host example.com \
  --subdomain shop.example.com \
  --families all --window 01:00-05:00 --time-zone America/Mexico_City \
  --max-rps 2 --max-requests 300 --max-run-seconds 1800 --expires-days 365 \
  --client-authorization signed-client-authorization.pdf --out scope-example.json
```

- The operator key must be in the trust ring with role **SECURITY_OFFICER** (or CISO) and a valid
  registration; `authorize` re-validates the scope it just signed.
- Hosts are exact (`host` or `host:port`). Wildcards must be listed one by one with
  `--wildcard-host *.example.com`. IP literals are not accepted.
- `subdomains` are only checked through DNS (dangling CNAME leads); no HTTP request is sent to them
  unless they are also listed as hosts.
- Limits: `max_requests_per_second` ≤ 5 (default 2, i.e. ≥ 500 ms between requests),
  `max_requests_per_run` ≤ 1000 (default 300), `max_run_seconds` ≤ 4 h (default 30 min), expiry ≤ 365 days.
- Unknown fields are rejected, so a scope can never switch on test-only behaviour.

## 2. Running a hunt

```sh
castle-gate hunter run --scope scope-example.json --trust-ring approver-trust-ring.json \
  --state-dir hunter-state --key operator-private.pem \
  --client-authorization signed-client-authorization.pdf \
  [--target www.example.com] [--family cors --family security-headers] \
  [--fix-repo www.example.com=/abs/path/to/site-clone --security-contact mailto:security@example.com \
   --gate-level C4 [--expectations approved-expectations.json]] [--json]
```

Refused before any request (exit 3, logged in the signed `hunter-refusals` stream): kill switch
engaged, scope invalid/forged/expired, client authorization hash mismatch, outside the window,
host or family not in the scope, host resolving to a private, link-local, CGNAT, reserved or
loopback address. DNS is resolved once and the IP is pinned for the whole run (TLS still
verifies the real hostname).

`--allow-loopback-for-tests` exists only for the local test harness; it unlocks loopback (never
private ranges) and cannot be expressed in a scope document.

Stops (logged, exit 2): HTTP 429 or 503, 3 consecutive 5xx, 3 consecutive network errors, kill
switch, window closed, request cap, time cap.

Exit codes: 0 no finding ≥ LOW; 1 HIGH/CRITICAL; 2 MEDIUM/LOW or stopped early; 3 refused/CLI error.

## 3. Test families

| id | what | references |
|---|---|---|
| sensitive-files | `/.env`, `/.git/config`, `/.git/HEAD`, backup archives/SQL dumps, `.DS_Store`, `/server-status`, public source maps (content-validated, soft-404 aware) | A05:2021, WSTG-CONF-04, CWE-538/527/540 |
| security-txt | RFC 9116 file present with `Contact:` | RFC 9116 |
| directory-listing | auto-index on common directories | WSTG-CONF-04, CWE-548 |
| admin-panels | login/admin surfaces (INFO, nothing submitted) | WSTG-CONF-05 |
| open-redirect | redirect params set to `https://castle-hunter-<run>.invalid/`; only `Location` is read | WSTG-CLNT-04, CWE-601 |
| reflected-input | inert marker with `< " '`, no script; unescaped reflection in HTML | WSTG-INPV-01, CWE-79 |
| cors | Origin reflection / `null` with credentials | WSTG-CLNT-07, CWE-942 |
| clickjacking | X-Frame-Options / CSP frame-ancestors | WSTG-CLNT-09, CWE-1021 |
| security-headers | HSTS, CSP, nosniff, Referrer-Policy, Permissions-Policy (same validators as the gate) | A05:2021, CWE-693 |
| mixed-content | `http://` subresources and form actions on HTTPS pages | A02:2021, CWE-319 |
| cookies | missing Secure / HttpOnly / SameSite (values redacted) | WSTG-SESS-02, CWE-614/1004/1275 |
| verbose-errors | stack traces, debug headers, version banners | WSTG-ERRH-01, CWE-209 |
| outdated-libraries | version banners/URLs vs. Castle Hunter's own signature list | A06:2021, CWE-1104 |
| http-methods | TRACE/TRACK advertised in `Allow` (TRACE is never sent) | WSTG-CONF-06 |
| host-header | `X-Forwarded-Host` / `Host` marker reflected | WSTG-INPV-17, CWE-644 |
| subdomain-takeover | dangling CNAMEs to takeover-prone providers (DNS only) | WSTG-CONF-10 |

A finding records severity, redacted evidence, reproduction commands and the recommendation.

## 4. Signed log

Every run is its own stream (`streams/hunt-<utc>-<rand>/`) in the monitor history format:
RFC 8785 canonical entries, Ed25519 signatures, `prev_entry_sha256` chain, signed head with an RFC
6962 Merkle root. Entries: `run-start` (scope, pinned IPs, limits), one `request` per request
(method, path, status, timing, selected headers, cookie values redacted), `finding`, `stop`,
`fix-prepared`, `lesson-proposed`, `run-end`. Each run's head is also appended to
`hunter-index-<client>`.

```sh
castle-gate hunter verify-log --state-dir hunter-state --pubkey operator-public.pem [--expect-head <sha256>]
```

Publish the latest head hash somewhere the hunter cannot rewrite (e.g. the client report) so a
rollback of the whole state directory is detectable with `--expect-head`.

## 5. Fix preparation

With `--fix-repo <host>=<abs path>` Castle Hunter prepares, in a temporary `git worktree`:

- `castle-hunter/fix-http-headers` — **vercel.json only** (headers merged into the catch-all rule;
  only adds or tightens; CSP gets a non-breaking baseline plus a strict Report-Only policy);
- `castle-hunter/fix-security-txt` — `public/.well-known/security.txt` (only with `--security-contact`);
- `castle-hunter/fix-source-maps` — one-token flip of an explicit `sourcemap: true` in one build config.

Each branch: allowed-files check, hooks disabled, unsigned commit by "Castle Hunter",
`branch.<name>.pushRemote=castle-hunter-no-push`, Castle Gate scan of the tree, `PR-DESCRIPTION.md`
and `fix-plan.json` under `runs/<run>/fixes/`. Existing branches are never overwritten. Code-level
findings get `REMEDIATION-PLAN-<host>.md` only. The owner reviews, pushes and opens the draft PR.

## 6. Learning loop (tighten-only)

Each confirmed finding type (LOW and above) is appended once, signed, to the `hunter-lessons`
stream as a **proposed** expectation (e.g. `require-header strict-transport-security`,
`forbid-public-path /.env`, `forbid-library-below jquery 3.5.0`). Review and approval:

```sh
castle-gate hunter lessons --state-dir hunter-state --pubkey operator-public.pem          # list (chain verified)
castle-gate hunter lessons --state-dir hunter-state --key operator-private.pem \
  --approve LSN-5b0ba4d06a93 --approve LSN-fbcbe0850ee2 --out approved-expectations.json  # explicit ids only
```

Operator review checklist before approving a lesson: the finding was confirmed by hand (reproduction
command), the expectation applies to **all** client sites at that gate level, and it does not
contradict a ratified policy. Consumers load the document with `lessons.loadExpectations()`, which
verifies the operator signature against the trust ring (SECURITY_OFFICER+) and accepts only
requirement-adding kinds; `mergeTightenOnly()` can only grow the set. Today the expectations are
enforced on prepared fix branches (`--expectations`); wiring them into `castle-gate scan` as
additional policy is a separate, reviewed change.

## 7. Kill switch

```sh
castle-gate hunter stop --state-dir hunter-state --reason "client asked to pause"
```

Creates `hunter-state/STOP`. Running hunts stop before their next request; new hunts are refused
until an operator reviews and deletes the file.

## 8. Running it nightly for real

Prerequisites, in this order: (1) the owner approves enabling it; (2) a signed client authorization
per client, kept out of band; (3) one scope per client signed by a SECURITY_OFFICER key; (4) a
persisted state directory and a protected operator key; (5) a scheduler. See
`docs/examples/castle-hunter.yml` (schedule commented out; manual dispatch only until enabled).
