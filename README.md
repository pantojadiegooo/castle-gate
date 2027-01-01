# Castle Security & Quality Gate (`@grupo-castillo/castle-gate`)

> **Deterministic Verifiable Software Assurance & Release Governance Infrastructure**  
> *Developed by Grupo Castillo Security & Software Architecture*

[![Standards](https://img.shields.io/badge/Standards-RFC%208785%20JCS%20%7C%20DSSE%20in--toto%20%7C%20SARIF%202.1.0%20%7C%20CycloneDX%201.5-blue)](#standards--framework-mappings)
[![Cryptographic-Assurance](https://img.shields.io/badge/PKI-Ed25519%20Digital%20Signatures-success)](#cryptographic-assurance--verification)
[![Evaluator](https://img.shields.io/badge/Evaluator-CQS%20v1.1%20Frozen-orange)](#cqs-v11-frozen-foundation)

---

## 1. Overview & Architectural Philosophy

Castle Gate is an authoritative, deterministic, cryptographic release governance infrastructure. It does **not** seek to be a Sonar clone or monolithic scanner. Instead, it serves as a **verifiable software assurance decision layer** that ingests evidence from native AST/static probes and specialized third-party sensors, binds the evidence to exact commit provenance, enforces immutable mathematical governance policies, and produces tamper-proof, cryptographically signed Release Certificates and DSSE in-toto attestations.

### The Architectural Flow:
$$\text{TARGET CODEBASE} \xrightarrow{\text{Probes \& Adapters}} \text{CANONICAL EVIDENCE} \xrightarrow{\text{CQS v1.1 Evaluator}} \text{MATHEMATICAL SCORE} \xrightarrow{\text{RATIFIED POLICY (C1--C6)}} \text{GATE DECISION} \xrightarrow{\text{Ed25519 SIGNER}} \text{VERIFIABLE CERTIFICATE}$$

* **CQS v1.1 (Frozen Single Source of Truth):** 65 atomic controls across 7 domains with 100.00 nominal weight.
* **Signals & Sensors:** Native high-speed AST and regex probes + specialized adapters (npm audit, OSV.dev, Semgrep, Gitleaks, axe-core, Lighthouse).
* **Cryptographic Layer:** RFC 8785 JSON Canonicalization Scheme (JCS), Ed25519 PKI digital signatures, and DSSE in-toto Statement attestations.
* **Independent Verifier (`castle-verify`):** Standalone offline CLI enabling downstream consumers and air-gapped environments to verify release authenticity without external dependencies or cloud APIs.

---

## 2. Key Capabilities & Engineering Invariants

* **Real Asymmetric Cryptography (Ed25519):** Eliminates falsifiable bare hashes. Release certificates and evidence packages are signed with Ed25519 private keys and verified against public keys.
* **RFC 8785 JSON Canonicalization (JCS):** Guarantees bit-for-bit identical cryptographic digests regardless of whitespace, key ordering, or JSON formatting differences.
* **Fail-Closed Default (DOM-02):** If dependency auditing (`npm audit` / `OSV.dev`) encounters a network outage or invalid JSON, it yields `INCONCLUSIVE` / `UNEXECUTED`. Castle Gate **never fabricates a passing score**.
* **Zero-Trust Hardening:** Resolves all symbolic links with `fs.realpathSync`, strictly verifies workspace boundary containment, enforces 5MB file caps, 20-level depth limits, and 20,000-character ReDoS regex guards.
* **Standards Interoperability:** Generates OASIS SARIF v2.1.0 reports, CycloneDX v1.5 JSON SBOMs, and SPDX v2.3 SBOMs.
* **Governed Exception Waivers:** Eliminates ad-hoc `ignore=true`. Exceptions are auditable, signed JSON objects with strict expiration dates that automatically fail closed upon expiry.
* **Merkle-Linked Evidence Chain:** Append-only cryptographic ledger linking sequential evaluation runs ($E_N \to E_{N-1}$).

---

## 3. Sensor Architecture: Native vs Ingested Signals

| Category | Analyzer / Sensor | Execution Mode | Scope & Responsibility |
| :--- | :--- | :--- | :--- |
| **Native Probe** | `CastleAstProbe` (Acorn) | 100% Offline / Local | Real ECMAScript AST parsing: `debugger;`, `eval()`, `new Function()`, `innerHTML`, cyclomatic complexity (>15), empty catch blocks. |
| **Native Probe** | `CastleSecurityProbe` | 100% Offline / Local | High-speed static secret scanning, plaintext HTTP endpoints, security headers configuration. |
| **Native Probe** | `CastleGitHistoryProbe` | 100% Offline / Local | Git commit log and patch scanner to detect credentials committed and deleted in past commits. |
| **Native Probe** | `CastleDomSemanticsProbe` | 100% Offline / Local | HTML5 semantic landmarks, heading hierarchy, viewport, lang, and alt attributes. |
| **Native Probe** | `CastleMaintainabilityProbe` | 100% Offline / Local | File size limits, nesting depth, lockfile presence, and wildcard dependencies. |
| **Ingested Adapter** | `NpmAuditAdapter` / `OsvAdapter` | Network / Pre-run JSON | Third-party dependency vulnerability scanning with strict fail-closed handling. |
| **Ingested Adapter** | `GitleaksAdapter` / `SemgrepAdapter` | External Ingestion | Ingestion and normalization of external SAST / deep secret scanning tools. |
| **Ingested Adapter** | `AxeAdapter` / `LighthouseAdapter` | External Ingestion | Accessibility violation ingestion (axe-core) and Core Web Vitals performance benchmarks. |

---

## 4. Quick Start & CLI Usage

### Installation

```bash
# Global or local installation
npm install -g @grupo-castillo/castle-gate
```

### 1. Generate Signing Keypair
```bash
castle-gate keygen --output-dir ./keys --project "MyProject"
# Outputs: ./keys/MyProject-private.pem (mode 0600) and ./keys/MyProject-public.pem
# Existing key files are never overwritten (exit 3).
```

### 2. Scan & Sign Local Release [Level C2]
```bash
castle-gate scan \
  --dir . \
  --level C2 \
  --project "PaymentService" \
  --commit "$(git rev-parse HEAD)" \
  --key ./keys/MyProject-private.pem \
  --output-dir ./.castle
```
*Outputs:*
* `.castle/evidence.json` (Bound Evidence Package with DSSE in-toto Attestation)
* `.castle/release-certificate.json` (Signed Release Authorization — only when the decision is `PASSED`)
* `.castle/reevaluation-package.json` (Signed input for `castle-gate reevaluate`; written when `--key` is given)
* `.castle/sarif.json` (OASIS SARIF v2.1.0 Report)
* `.castle/sbom-cyclonedx.json` (CycloneDX v1.5 JSON SBOM)
* `.castle/compliance-report.html` (Self-contained Audit Report)

**The CLI is strict and fail-closed:**

* **The level is explicit.** `scan`, `evaluate` and `reevaluate` require `--level C1..C6`. `scan` also accepts the `default_level` of an operator `--config` file. There is no implicit default level. A `.castlegaterc.json` inside the scanned repository can raise the level, never set or lower it. An invalid level exits 3.
* **Arguments are validated.** An unknown command or flag (for example `--levle C6`), a flag without its value, a non-numeric or out-of-range number, a repeated flag or a stray argument exits 3. Running `castle-gate` with no command prints the usage on stderr and exits 3.
* **Signing never uses a throwaway key.** `--sign` and `--attest` require `--key <private.pem>`. A missing key file, a public key passed as `--key`, or a `--pubkey` that does not match it exits 3.
* **`--commit` must be what was scanned.** When `--dir` is inside a git repository, `--commit` must be the full 40/64-hex SHA of `HEAD`. A mismatch, an abbreviated SHA or an unreadable `HEAD` (e.g. git's *dubious ownership* check in containers) exits 3. Outside git, the commit is recorded as unverified in `scan_integrity.commit_verification`, and the scan cannot pass at C4 and above.
* **Supply-chain errors are evidence.** `supply_chain_evidence.dependency_audit` is `{status, tool, reason}` with `status` `PASS | FAIL | N/A | INCONCLUSIVE | UNEXECUTED`. `N/A` only means there is no dependency manifest. A `package.json` without `package-lock.json`/`npm-shrinkwrap.json`, an unsupported or malformed lockfile, offline mode with locked dependencies, an OSV error or an `INCONCLUSIVE` adapter result are all `INCONCLUSIVE`, which cannot pass at C4 and above. An unavailable CISA KEV catalog sets `supply_chain_evidence.cisa_kev.catalog_available=false`. A build-provenance failure is recorded in `scan_integrity.provenance_error` and marks the scan incomplete, which is never a pass.
* **Diagnostics go to stderr:** configuration warnings (`[CONFIG WARNING]`, e.g. keys dropped from a repository config), the resolved level, an `[EVIDENCE]` summary of coverage, N/A provenance, security/data execution, unexecuted controls, scan integrity and dependency audit, and the `[COVERAGE PLAN]` (see below).

### Evidence coverage (applicable weight)

Coverage is measured over the **applicable** CQS weight: `measured (PASS/FAIL) / (nominal − evidence-backed N/A)`.

* **Evidence-backed N/A** carries a non-empty `na_reason`/`details` and comes from a registered producer: a native probe (stamped `evidence_producer`), an operator sensor (`--live`, `--lighthouse`, `--crux`, `--sarif`, dependency audit, lockfile integrity) or an honored signed attestation. Any other N/A (default, config, unknown source, no reason) counts as **unmeasured**, and a required control with such an N/A is pending.
* **N/A cap:** at most C1 40 %, C2 35 %, C3 30 %, C4 25 %, C5 20 %, C6 15 % of the nominal weight may be excluded as N/A. Above the cap the extra N/A counts as unmeasured and the decision is `EVIDENCE_PENDING` (`NA_EXCLUSION_CAP_EXCEEDED`).
* **Floors (applicable weight):** C1 30 %, C2 50 %, C3 70 %, C4 90 %, C5 95 %, C6 100 % (`INSUFFICIENT_EVIDENCE_COVERAGE`).
* **Certificate at every level, C1 included:** SEC-01.1 is a required control from C1 up. The most basic level still checks the live certificate (valid chain, correct hostname, not expired and not expiring within 30 days) with `scan --live --site-url <https url>`. Without that run C1 is `EVIDENCE_PENDING`; a bad certificate is `BLOCKED`.
* **Security and data at 100 % (C3+):** every SEC control plus MNT-02.1 / MNT-02.2 must be PASS/FAIL or evidence-backed N/A; otherwise `EVIDENCE_PENDING` (`SECURITY_DATA_CONTROLS_UNEXECUTED`) lists exactly which ones are missing.
* Overrides are tighten-only: they can raise a floor, lower the cap or turn on the security/data rule, never the opposite.
* **Coverage plan:** for every unmeasured control the gate names the sensor that produces it (e.g. SEC-01.1 ⇒ `--live`, PER-01.1 ⇒ `--lighthouse`, MNT-02.2 ⇒ dependency audit, ACC-02.2 ⇒ `castle-gate attest`). It is printed as `[COVERAGE PLAN]` on stderr and stored in `gate_decision.evidence_completeness.coverage_plan` and in the signed evidence (`assessment.evidence_coverage`), together with nominal / applicable / measured weight, both percentages and the N/A provenance list.

On a static Astro + Vercel site about 13.9 points are legitimately N/A (no server routes, logins, sessions, cookies, health endpoints or HTTP 500 page). The native scan alone measures about 66 % of the applicable weight; with `--live`, `--lighthouse`, `--crux`, the dependency audit and signed attestations it reaches 100 %.

### Ingesting external reports (Lighthouse, CrUX, SARIF)
```bash
castle-gate scan --dir . --level C4 --commit "$(git rev-parse HEAD)" \
  --site-url https://www.example.com \
  --lighthouse ./reports/lhr/ \
  --crux ./reports/crux.json \
  --sarif ./reports/semgrep.sarif --sarif ./reports/gitleaks.sarif \
  --report-max-age-hours 24
```
Reports are read only from these operator flags (never discovered in the scanned repository), validated strictly and bound into the signed evidence: `gate_evidence.ingested_reports` records the flag, path and SHA-256 of each file, in `evidence.json` and in the reevaluation package. A malformed report, a report for another host than `--site-url`, a SARIF whose `versionControlProvenance` names another commit than `--commit`, an unsupported SARIF tool or the same report given twice exits 3.

| Source | Controls | Rule |
| :--- | :--- | :--- |
| `--lighthouse` (LHR, navigation mode, Lighthouse ≥ 10; repeatable or a directory) | PER-01.1 LCP ≤ 2.5 s · PER-03.1 CLS ≤ 0.1 · PER-02.1 **TBT ≤ 200 ms as the documented lab proxy for INP** (navigation runs cannot measure INP) · PER-04.3 `uses-text-compression` · PER-04.4 `uses-http2` (UNEXECUTED when the audit is absent) · ACC-03.1 `color-contrast` · UX-02.1 `tap-targets` (a `target-size` failure also fails it) · UX-02.2 `target-size` · UX-01.2 `font-size` + `viewport` · SEC-05.2 FAIL only, when console errors carry server stack traces | Upper median per URL, worst URL wins. Thresholds are the registry's, tightened at C5/C6. LCP between 2.5 s and 4 s is non-compliant (FAIL). Reports older than `--report-max-age-hours` (default 24, from `fetchTime`) and unthrottled runs (`throttlingMethod: provided`) are UNEXECUTED. Mixed form factors exit 3. |
| `--crux` (`records:queryRecord` response) | PER-01.2 LCP p75 ≤ 2500 ms · PER-02.2 INP p75 ≤ 200 ms · PER-03.2 CLS p75 ≤ 0.1 | `NOT_FOUND` or a missing metric is N/A ("insufficient real-user traffic in CrUX"). Other API errors and records older than max age + 96 h are UNEXECUTED. |
| `--sarif` (SARIF 2.1.0; repeatable) | Semgrep: SEC-04.1 injection, SEC-04.2 XSS · Gitleaks / TruffleHog: SEC-05.1 | Error/warning-level Semgrep results FAIL the control, error-level ones also trigger GB-03. Any secret-scanner result FAILs SEC-05.1 and triggers GB-02. Zero results PASS only the categories the run's ruleset declares. A run without `results` or with a failed invocation is UNEXECUTED. SARIF suppressions are ignored (use governed waivers). |
| dependency audit | MNT-02.2 from `supply_chain_evidence.dependency_audit` (INCONCLUSIVE ⇒ UNEXECUTED) · MNT-02.1 adds SRI integrity for every locked package, pinned git dependencies, no plain-http resolution and floating specs beyond `*`/`latest`/`>=` | yarn/pnpm lockfiles are UNEXECUTED for MNT-02.1. |

Without a report, its controls are UNEXECUTED, never PASS. An external PASS never overrides a native FAIL or UNEXECUTED (precedence FAIL > UNEXECUTED > PASS > N/A). The Action takes the same reports as the inputs `lighthouse`, `crux`, `sarif` (one path per line), `site-url` and `report-max-age-hours`.

### Observing the deployed site (`--live`)
```bash
castle-gate scan --dir . --level C4 --commit "$(git rev-parse HEAD)" \
  --site-url https://www.example.com --live [--live-path /pricing --live-path /contact]
```
Opt-in only: the live sensor runs when the operator passes `--live` (Action input `live: 'true'`, paths as `live-path`, one per line); it is never enabled by default or by repository config. It uses `node:tls`/`node:https`/`node:http` only, sends GET requests with the fixed User-Agent `Castle-Gate-Live/<version>`, no cookies or credentials, 10 s per request, 60 s and at most 20 network operations in total, and never follows a redirect it has not inspected (only same-host https hops are followed). `--site-url` must be the canonical https host: redirects to another host are recorded and fail SEC-01.2.

| Control | PASS only when | FAIL when |
| :--- | :--- | :--- |
| SEC-01.1 | SNI handshake validates the chain (`rejectUnauthorized`), hostname matches, TLS ≥ 1.2, certificate valid ≥ 30 days | any of those is false (subject, issuer, validTo, protocol, cipher and SHA-256 fingerprint are recorded) |
| SEC-01.2 | `http://host/` answers 301/308 to `https://<same host>` | 2xx over plain HTTP (also triggers GB-01), temporary 302/307, other host, non-https Location |
| SEC-02.1–02.6, SEC-05.3, PER-05.1 | the home page and up to 5 same-origin pages (`sitemap.xml` / `sitemap-index.xml`, or `--live-path`) pass the **same validators as the deploy-config probe**; a CSP nonce must change between responses | any observed page fails a rule |
| PER-04.3 | every compressible text response ≥ 1400 bytes is `br` or `gzip` (request advertises `Accept-Encoding: br, gzip`) | one is not |
| PER-04.4 | ALPN negotiates `h2` | only HTTP/1.1 (an `Alt-Svc` h3 advertisement is UNEXECUTED: it cannot be verified) |
| SEC-05.2 | two random `/castle-gate-<hex>` paths show no stack trace, debug dump or debug header (a soft-404 200 is a warning) | stack-trace / debug patterns (`at fn (file:line)`, `Traceback`, `node_modules/`, `ORA-`, `SQLSTATE`, ...) in any error response |

DNS failures, refused connections and timeouts are UNEXECUTED, never PASS. If TLS does not validate, no HTTP request is sent and every header control is UNEXECUTED. Merge follows FAIL > UNEXECUTED > PASS > N/A: a live FAIL beats a config PASS; a live PASS never clears a native FAIL or UNEXECUTED (it is recorded as `live_observation`), because the live site is **the observed state of the deployment at time T, not proof that the scanned commit is what is deployed**. The full observation (requests, statuses, headers with cookie values redacted, TLS facts, timestamps) is stored in `gate_evidence.live_site` with the SHA-256 of its RFC 8785 canonical JSON, and listed in `gate_evidence.ingested_reports` as `--live`.

`--live-ca <pem>` adds CA certificates to the default trust (it never replaces it). Use it only for private CAs or tests; the CA file's fingerprints are recorded in the observation.

### Reevaluating a signed package against new threat intelligence
```bash
castle-gate reevaluate \
  --package ./.castle/reevaluation-package.json \
  --level C4 \
  --key ./keys/MyProject-public.pem \
  --block-kev
```
The package must carry an Ed25519 signature that verifies against the operator key (`--key` or `--trust-anchor`; `--revocations`/`--revocation-key` are honoured). Unsigned, forged or tampered packages are rejected with exit 1. A missing key or level exits 3, and so does a package without a complete CQS result (a verdict is never invented). Any policy embedded in the package is ignored: policy comes only from `--level` and the operator's flags, which can only tighten the ratified matrix. The package's signed scan integrity, CQS result and evidence feed the decision.

### Evaluating pre-collected evidence
`castle-gate evaluate --evidence <file.json> --level <C1..C6> [--commit <sha>] [--policy <policy.json>]`. `--policy` must be JSON. It is merged **tighten-only** on top of the ratified matrix, so it can never lower a minimum or drop a required control.

### Verifying with `castle-gate`
`castle-gate verify-cert --cert <release-certificate.json> --key <public.pem>` is always a release-authorization check. `castle-gate verify --type evidence|runtime-snapshot|attestation --artifact <file> --key <public.pem>` checks other artifact kinds (never a release authorization). Both accept `--trust-anchor`, `--require-trust-anchor`, `--revocations`, `--revocation-key`, `--require-revocation-check`, `--commit`, `--policy-hash`, `--report`, `--sarif`, `--sbom`, `--subject` and `--transparency`, with the same semantics as `castle-verify` below.

### GitHub Action
```yaml
- uses: actions/checkout@v4
- uses: grupo-castillo/castle-gate@<full-commit-sha>
  id: gate
  with:
    level: C4                     # required: C1..C6, anything else fails the step (exit 3)
    directory: .
    output-dir: .castle
    environment: production
    project-name: my-service
    # commit: defaults to github.sha and must equal HEAD of the checkout
    # signing-key: path to an Ed25519 private key PEM (optional)
    # offline: 'false'
- run: echo "decision=${{ steps.gate.outputs.gate-decision }} score=${{ steps.gate.outputs.cqs-score }}"
  if: always()
```
The action runs `castle-gate/cli/action.js`. It reads the `INPUT_*` variables, runs `scan`, writes the outputs `gate-decision`, `cqs-score`, `exit-code` and `certificate-path` to `$GITHUB_OUTPUT` (heredoc format with random delimiters), and exits with the gate exit code. The step succeeds **only** when the decision is `PASSED`. Invalid inputs, an unreadable git `HEAD` and crashes exit 3 with `gate-decision=ERROR`.

### 3. Independently Verify Release Offline (`castle-verify`)
Downstream consumers or air-gapped deployment gates can verify authenticity. `castle-verify` is fail-closed: a certificate is **VALID** only if

* it carries an Ed25519 signature over its RFC 8785 canonical payload, and that signature verifies against a key **you** supply (`--key` or `--trust-anchor`). Public keys or key ids embedded in the certificate are never trusted, and unsigned (digest-only) artifacts are always INVALID;
* `authorization_status` is `AUTHORIZED_FOR_RELEASE` (a correctly signed `BLOCKED` certificate is INVALID);
* it is inside its validity window: `issued_at` is not in the future (5-minute skew tolerance) and the signed `expires_at` has not passed (default 30 days; legacy certificates without `expires_at` expire 30 days after `issued_at`);
* every requested binding is present and exact: `--commit` and `--policy-hash` fail when the certificate does not contain them;
* with `--revocations` / `--require-revocation-check`, a revocation manifest signed by the authority key given in `--revocation-key` (which must differ from the signing key) shows the key is not revoked. A key revoked for `KEY_COMPROMISE` invalidates every certificate it signed, whatever its `issued_at`.

```bash
# Basic Cryptographic Verification (release authorization bound to an exact commit)
castle-verify \
  --cert ./.castle/release-certificate.json \
  --key ./.castle/MyProject-public.pem \
  --commit "1234567890abcdef1234567890abcdef12345678"

# Strict Verification with Independent Trust Anchor & Revocation Enforcement
castle-verify \
  --cert ./.castle/release-certificate.json \
  --trust-anchor ./trust-anchors.json \
  --require-trust-anchor \
  --revocations ./revocations.json \
  --revocation-key ./revocation-authority-public.pem \
  --require-revocation-check \
  --commit "1234567890abcdef1234567890abcdef12345678"

# Verify signed evidence and its bound reports (authentic evidence, NOT a release authorization)
castle-verify \
  --type evidence \
  --artifact ./.castle/evidence.json \
  --key ./.castle/MyProject-public.pem \
  --report ./.castle/compliance-report.html \
  --sarif ./.castle/sarif.json

# Output: VERDICT: [VALID] (Signed release authorization verified against operator key) (Exit Code 0)
```

Other artifact kinds must be named explicitly with `--type evidence | runtime-snapshot | attestation` (DSSE). They can be VALID as authentic artifacts but are never reported as a release authorization.

### Governed waivers
A waiver is honored only when the scan receives an operator-supplied Approver Trust Ring (CLI: `castle-gate scan --waivers <waivers.json> --trust-ring <ring.json>`; API: `trust_ring` as an `ApproverTrustRing` or a path to its JSON — never read from the scanned repository's configuration) and the waiver has a valid future ISO-8601 `expires_at` (at most 365 days after `approved_at`) and an Ed25519 signature from a ring approver whose role covers the control. Without a trust ring every waiver is rejected and logged, never applied.

---

## 5. Canonical POSIX Exit Codes

| Exit Code | Gate Decision State | Meaning |
|:---:|---|---|
| **`0`** | `PASSED` / `VALID` | **Release Authorized / Cryptographically Authenticated.** Never returned for any other decision. |
| **`1`** | `BLOCKED` / `INVALID` | **Release Vetoed / Verification Failure (Tampering / Gate Breaker / forged reevaluation package).** |
| **`2`** | `REQUIRES_REMEDIATION` / `EVIDENCE_PENDING` / `CONDITIONAL` | **Release Held (Score Deficit / Missing or Incomplete Evidence / Conditional approval).** |
| **`3`** | `CLI_ERROR` | **Configuration or argument error:** no or unknown command, unknown flag, missing flag value, invalid level, `--sign` without `--key`, `--commit` ≠ `HEAD`, invalid action input. Also **any crash**: uncaught exceptions, unhandled promise rejections and non-numeric results. |

`castle-gate help` and `castle-gate version` exit 0. Utility commands (`keygen`, `key-backup`, `key-restore`) exit 0 on success.

---

## 6. Standards & Framework Mappings

Castle Gate maps CQS v1.1 evaluation results to international frameworks:

* **OWASP ASVS v4.0.3** (Application Security Verification Standard)
* **MITRE CWE** (Common Weakness Enumeration)
* **NIST SSDF v1.1** (SP 800-218)
* **NOM-151-SCFI-2016** (Mexican Digital Data Conservation Standards)
* **LFPDPPP Art. 19** (Mexican Personal Data Protection Regulations)
* **CNBV CUB Art. 142** (Mexican Banking Commission Information Security Rules)

> [!NOTE]
> **Regulatory Notice**: Traceability mappings indicate structural alignment between CQS controls and external standards. A `MAPPED` status does **not** constitute formal legal certification or regulatory clearance. Official certification requires independent accredited audits.

---

## 7. Governance, Assurance Scope & Threat Model

For detailed documentation on cryptographic trust chains, governance, and assurance boundaries:
* [Assurance Scope & Evaluation Model](./docs/security/ASSURANCE_SCOPE.md)
* [CQS Versioning Process & Freeze Governance](./docs/governance/CQS-VERSIONING-PROCESS.md)
* [Official Claims & Anti-Claims Register](./CASTLE-GATE-CLAIMS-AND-ANTI-CLAIMS-v1.0.md)
* [Release Handoff & Architecture Dossier](./docs/RELEASE_HANDOFF_v1.0.0.md)
* [Threat Model & Invariant Protections](./SECURITY-THREAT-MODEL.md)
* [Vulnerability Disclosure Policy](./SECURITY.md)

---

## 8. License

Copyright © 2026 Grupo Castillo Security & Software Architecture. All rights reserved.
See [LICENSE](./LICENSE) for terms.

