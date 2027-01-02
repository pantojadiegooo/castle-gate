#!/usr/bin/env node

/**
 * Castle Security & Quality Gate — CLI Interface
 *
 * Commands:
 *   scan           Executes Native Probes, evaluates Gate rules, and emits sealed certificate.
 *   evaluate       Evaluates pre-collected evidence against a Gate level.
 *   reevaluate     Reevaluates a SIGNED reevaluation package against updated threat intelligence.
 *   verify-cert    Verifies a Release Certificate (release authorization check).
 *   verify         Verifies a release certificate, evidence, runtime snapshot or DSSE (--type).
 *   verify-runtime Compares a runtime snapshot against an authorized baseline.
 *   keygen         Generates an Ed25519 asymmetric key pair.
 *   key-backup     Encrypts and backs up an Ed25519 private key using AES-256-GCM.
 *   key-restore    Restores an Ed25519 private key from an encrypted backup envelope.
 *   attest         Signs a manual-review attestation for a manual-eligible CQS control.
 *   monitor        Continuous production monitoring (baseline|run|vulns|verify|remediate|backups; see monitor-cmd.js).
 *   version        Displays engine and frozen specification metadata.
 *   help           Displays usage and command syntax.
 *
 * Fail-closed CLI contract:
 *   - exit 0 ONLY when the gate decision is PASSED (or a verification is VALID / a utility
 *     command such as keygen succeeded);
 *   - exit 1 BLOCKED / INVALID, exit 2 REQUIRES_REMEDIATION / EVIDENCE_PENDING / CONDITIONAL;
 *   - exit 3 for any CLI/configuration error, unknown command or flag, missing flag value,
 *     invalid level, crash (uncaught exception / unhandled rejection) or non-numeric result.
 */

'use strict';

const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const gate = require('../index');
const { loadKey, generateKeyPair, saveKeyPair, deriveKeyId } = require('../crypto/signing-key');
const { signPayload } = require('../crypto/signer');
const { canonicalize } = require('../crypto/canonicalizer');
const { verifyAssuranceArtifact } = require('../verifier/castle-verify');
const { createKeyBackup, restoreKeyBackup, saveKeyBackupToFile } = require('../crypto/key-backup');
const { loadCastleGateConfig } = require('../config/config-loader');
const { verifyCommitAgainstHead } = require('../evidence/git-resolver');
const { resolveApproverTrustRing } = require('../policy/approver-trust-ring');
const { loadOperatorReports, applyIngestedEvidence, IngestionError, DEFAULT_REPORT_MAX_AGE_HOURS } = require('../evidence/ingestion');
const { prepareLiveOptions, runLiveSiteProbe, applyLiveEvidence, liveBinding, LiveConfigError, LIVE_BYPASS_ENV } = require('../evidence/live/live-site-probe');
const manualAttestation = require('../policy/manual-attestation');
const { loadOperatorAllowlist } = require('../secrets');

const EXIT_PASSED = 0;
const EXIT_BLOCKED = 1;
const EXIT_HELD = 2;
const EXIT_CLI_ERROR = 3;

const REEVALUATION_PACKAGE_SCHEMA = 'castle-gate/reevaluation-package/v1';
const REEVALUATION_PACKAGE_FILE = 'reevaluation-package.json';
// Levels from which an unverifiable --commit binding can never be authorized.
const COMMIT_VERIFICATION_REQUIRED_FROM = 'C4';

const USAGE = `
Castle Security & Quality Gate CLI (v${gate.GATE_VERSION})
Usage: castle-gate <command> [options]

Commands:
  scan                   Run native probes on a directory and evaluate release gate (requires --level)
  evaluate               Evaluate pre-collected evidence against a gate policy (requires --level)
  reevaluate             Reevaluate a SIGNED reevaluation package against updated threat intelligence
                         (requires --package, --level and --key/--trust-anchor)
  verify-cert            Verify a release certificate (release authorization check)
  verify                 Verify an artifact; --type release-certificate|evidence|runtime-snapshot|attestation
  verify-runtime         Compare runtime state against an authorized baseline certificate
  keygen                 Generate a new Ed25519 signing keypair
  key-backup             Encrypt and backup an Ed25519 private key using AES-256-GCM
  key-restore            Restore an Ed25519 private key from an encrypted backup
  attest                 Sign a manual-review attestation (reviewer key) for a manual-eligible control
  seal                   Verifiable "Protegido por Castle Gate" seal: issue | verify | widget | page (seal --help)
  report                 Client reports: monthly (signed HTML + JSON twin) | verify (report --help)
  shield                 Runtime protection: middleware | firewall-rules | ingest | unblock | status (shield help)
  panel                  Client panel (static, verified) | securitytxt (RFC 9116) | notice (panel --help)
  version                Print version and CQS specification metadata
  help                   Print this message

Exit codes: 0 PASSED / VALID only; 1 BLOCKED / INVALID; 2 REQUIRES_REMEDIATION / EVIDENCE_PENDING /
CONDITIONAL; 3 CLI or configuration error, unknown command or flag, crash.

Options:
  --dir, -d <path>           Target directory for scanning (default: current directory)
  --level, -l <level>        Gate policy level: C1..C6. REQUIRED for scan (unless an operator --config sets
                             default_level), evaluate and reevaluate. There is no implicit default level.
  --project, -p <name>       Project name identifier
  --env <environment>        Environment target (default: production)
  --commit <sha>             Git commit SHA for immutable binding. scan: must equal HEAD when --dir is in
                             a git repository (full 40/64-hex SHA); outside git it is recorded as unverified
                             and can never pass at ${COMMIT_VERIFICATION_REQUIRED_FROM}+.
  --config <path>            Operator JSON configuration file (.castlegaterc.json); trusted. Its
                             required_routes lists pages the rendered build must contain (a target
                             .castlegaterc.json may only add routes); without it the set is derived
                             from the site (index + static src/pages).
  --cert, -c <path>          Path to release certificate for verification
  --artifact, -a <path>      Path to artifact for verification
  --type <kind>              verify: release-certificate (default) | evidence | runtime-snapshot | attestation
  --key, -k <path>           scan: Ed25519 PRIVATE key used to sign; verify/reevaluate: operator PUBLIC key
  --pubkey <path>            Public key matching --key (scan); must correspond to the private key
  --sign                     Sign artifacts (requires --key; a throwaway key is never used)
  --trust-anchor <path>      Independent trust anchor store JSON
  --require-trust-anchor     Fail closed unless the verifying key is anchored
  --revocations <path>       Signed key revocation manifest JSON
  --revocation-key <path>    Revocation authority public key that signed the manifest
  --require-revocation-check Fail closed unless the key is proven not revoked
  --policy-hash <sha256>     verify: expected canonical policy hash
  --waivers <path>           Waiver JSON (scan); honored only with --trust-ring
  --trust-ring <path>        Operator Approver Trust Ring JSON (never read from the scanned repository)
  --attestations <path>      scan: signed manual-review attestations JSON (operator file; requires
                             --trust-ring). Only manual-eligible controls; never overrides a sensor FAIL.
  --policy <path>            evaluate: tighten-only JSON policy override
  --passphrase <phrase>      Passphrase for key backup / recovery
  --out <path>               Output file path for backup or artifacts
  --output-dir, -o <path>    Directory to store artifacts and compliance report (default: .castle)
  --json                     Output evaluation result as JSON

Quality Engineering Options:
  --coverage <path>          Path to LCOV coverage report (lcov.info)
  --require-coverage         Require measurable code coverage (fail-closed on 0 lines)
  --min-coverage <num>       Minimum line coverage percentage (0.0-100.0)
  --min-branch-coverage <num> Minimum branch coverage percentage (0.0-100.0)
  --max-duplication <num>    Maximum allowable code duplication percentage (0.0-100.0)
  --max-complexity <num>     Maximum allowable function cyclomatic complexity

Supply Chain Security Options:
  --image <ref>              Container image reference to inspect (e.g. node@sha256:...)
  --iac-dir <path>           Directory of Infrastructure as Code files to scan
  --offline                  Execute in offline / air-gapped mode using local snapshots
  --intel-dir <path>         Path to threat intelligence snapshots directory (CISA KEV, EPSS)
  --package <path>           Path to signed reevaluation package (reevaluation-package.json)
  --max-rps <num>            Maximum allowable Risk Priority Score (0.0-100.0)
  --max-p1 <num>             Maximum allowable P1_IMMEDIATE vulnerabilities
  --max-p2 <num>             Maximum allowable P2_HIGH vulnerabilities
  --block-kev                Block release if any actively exploited CISA KEV CVE is found
  --max-epss <num>           Maximum allowable EPSS exploit probability (0.0-1.0)

Provenance, Attestations & Transparency Options:
  --attest                   Generate signed in-toto Statement v1 attestation bundle (DSSE; requires --key)
  --rekor                    Record attestation in Rekor transparency log (or offline Merkle ledger)
  --hermetic                 Enforce hermetic build requirements in provenance policy
  --subject <path>           Path to physical subject artifact to bind in-toto statement
  --transparency <path>      Path to transparency log receipt for verification
  --min-slsa <level>         Minimum SLSA provenance level to enforce (1, 2, 3)
  --require-provenance       Require build provenance in release policy
  --require-signed-attest    Require signed in-toto DSSE attestation

Runtime Verification Options:
  --baseline <path>          Authorized baseline release certificate
  --snapshot <path>          Runtime snapshot JSON
  --runtime-artifact <path>  Deployed artifact to observe
  --runtime-config <path>    Runtime configuration JSON

External Report Ingestion (scan; reports are only read from these operator paths, never discovered
in the scanned repository; each report's SHA-256 is bound into the signed evidence):
  --lighthouse <file|dir>    Lighthouse LHR JSON (navigation mode); repeatable, or a directory of runs
                             (median per URL, worst URL wins). Requires --site-url.
  --crux <file>              CrUX API records:queryRecord response JSON (NOT_FOUND => field N/A).
                             Requires --site-url.
  --crux-origin <origin>     Operator-only: the https origin the CrUX record must be for (e.g. the production
                             origin while --site-url is a preview deployment). The record key must equal it
                             exactly; staleness rules are unchanged. Without it the record must be on --site-url's host.
  --sarif <file>             SARIF 2.1.0 from Semgrep, Gitleaks or TruffleHog; repeatable.
                             (verify: the single SARIF report bound to the certificate.)
  --site-url <https url>     Audited site; every Lighthouse/CrUX report must be for this host.
  --report-max-age-hours <n> Maximum report age from fetchTime (default ${DEFAULT_REPORT_MAX_AGE_HOURS}); stale => UNEXECUTED

Native secrets scan (scan; always on — working tree + every reachable commit, reflog included):
  --secrets-allowlist <json> Operator-only fingerprint allowlist (never read from the scanned repository; a file
                             inside --dir is rejected). {"entries":[{"fingerprint":"<sha256>","reason":"rotated",
                             "rule":"<optional>","path":"<optional>","expires":"<optional ISO date>"}]}
  --secrets-max-commits <n>  History cap (default 10000 commits). Capped or shallow history at C4+ is UNEXECUTED
                             unless --secrets-min-history-depth first-parent commits were scanned.
  --secrets-min-history-depth <n>  Required depth for partial history at C4+ (default 100; the central bridge
                             fetches --depth=101).

Live-site evidence (scan; opt-in, never enabled by default or by repository config):
  --live                     Observe the deployed --site-url: TLS (SEC-01.1), HTTP->HTTPS (SEC-01.2), security
                             headers (SEC-02.x, SEC-05.3), caching (PER-05.1), compression (PER-04.3), HTTP/2
                             (PER-04.4) and error leakage on random 404 paths (SEC-05.2). GET only, no cookies or
                             credentials, 10 s per request, 60 s and 20 requests in total. Network errors =>
                             UNEXECUTED. The observation is bound by SHA-256 in gate_evidence.live_site: it is the
                             deployment's state at that time, not proof that this commit is deployed. Requires --site-url.
  --live-path <path>         Same-origin page to observe besides the home page (repeatable, max 5); replaces sitemap discovery.
  --live-ca <pem>            Extra CA certificate(s) ADDED to the default trust (private CA / testing only).
  --live-bypass-header <name>  Operator-only: send ONE extra request header named <name> (e.g.
                             x-vercel-protection-bypass) whose value is read from the environment variable
                             ${LIVE_BYPASS_ENV} (never from argv). Sent only over https to the exact --site-url host
                             (never over plain http, never off-host); redacted in every log and in the evidence.

License compliance & repository hygiene:
  --license-policy <path>    scan: operator license policy JSON (castle-gate/license-policy/v1: allow, deny,
                             unknown, unlisted, dev_dependencies, time-boxed exceptions). Refused when it lives
                             inside the scanned repository. Default: deny AGPL/SSPL/BUSL/Elastic/PolyForm/unknown
                             licenses of production dependencies (=> MNT-02.1 FAIL).
  castle-gate self-check [--dir <path>] [--json] [--out <file>]
                             Offline Scorecard-style hygiene of a repository (Dangerous-Workflow, Token-Permissions,
                             Binary-Artifacts, Dependency-Update-Tool, Pinned-Dependencies, Security-Policy, License).
                             Exit 0 pass, 1 dangerous workflow / token / binary failure, 2 weak check (< 5/10).

Manual Review Attestations (attest):
  castle-gate attest --control <id> --result PASS|FAIL|N/A --method "<how it was reviewed>"
                     --project <name> --key <reviewer-private.pem> --expires-days <1..90> --output <file>
                     (--commit <40-hex sha> | --site-url <https url> (--dir <built site> | --content-digest sha256:<hex>))
                     [--na-reason "<why>"  (required with N/A)]
  The output file is a JSON array; an existing attestations file is appended to.

Continuous Production Monitoring (monitor):
  castle-gate monitor baseline|run|vulns|verify|remediate|backups ...   (castle-gate monitor help)
`;

function printUsage(stream = process.stdout) {
  stream.write(USAGE + '\n');
}

// ---------------------------------------------------------------------------------------------
// Argument parsing (strict: unknown flags, missing values, bad numbers and duplicates are errors)
// ---------------------------------------------------------------------------------------------

const COMMANDS = new Set([
  'help', 'version', 'keygen', 'key-backup', 'backup-key', 'key-restore', 'restore-key',
  'verify-cert', 'verify', 'reevaluate', 'verify-runtime', 'runtime-verify', 'scan', 'evaluate', 'attest', 'self-check'
]);

/** flag -> { key, kind } ; kind: bool | string | list (repeatable string) | float | int | level */
const FLAG_SPECS = (() => {
  const specs = {};
  const def = (names, key, kind, range) => { for (const n of names) specs[n] = { key, kind, range }; };
  def(['--require-trust-anchor'], 'requireTrustAnchor', 'bool');
  def(['--require-revocation-check'], 'requireRevocationCheck', 'bool');
  def(['--level', '-l'], 'level', 'level');
  def(['--dir', '-d'], 'scanDir', 'string');
  def(['--evidence', '-e'], 'evidencePath', 'string');
  def(['--cert', '--certificate', '-c'], 'certificatePath', 'string');
  def(['--artifact', '-a'], 'artifactPath', 'string');
  def(['--type'], 'artifactType', 'string');
  def(['--policy'], 'policyPath', 'string');
  def(['--policy-hash'], 'expectedPolicyHash', 'string');
  def(['--output-dir', '-o'], 'outputDir', 'string');
  def(['--project', '-p'], 'project', 'string');
  def(['--env', '--environment'], 'env', 'string');
  def(['--commit'], 'commit', 'string');
  def(['--config'], 'configPath', 'string');
  def(['--key', '-k'], 'keyPath', 'string');
  def(['--pubkey'], 'pubkeyPath', 'string');
  def(['--trust-anchor'], 'trustAnchorPath', 'string');
  def(['--trust-ring'], 'trustRingPath', 'string');
  def(['--revocations', '--revocation-manifest'], 'revocationsPath', 'string');
  def(['--revocation-key'], 'revocationKeyPath', 'string');
  def(['--passphrase'], 'passphrase', 'string');
  def(['--out', '--output'], 'outPath', 'string');
  def(['--waivers'], 'waiversPath', 'string');
  def(['--attestations'], 'attestationsPath', 'string');
  def(['--control'], 'attestControl', 'string');
  def(['--result'], 'attestResult', 'string');
  def(['--method'], 'attestMethod', 'string');
  def(['--na-reason'], 'attestNaReason', 'string');
  def(['--content-digest'], 'attestContentDigest', 'string');
  def(['--expires-days'], 'attestExpiresDays', 'int', [1, 90]);
  def(['--sarif'], 'sarifPaths', 'list');
  def(['--lighthouse'], 'lighthousePaths', 'list');
  def(['--crux'], 'cruxPath', 'string');
  def(['--crux-origin'], 'cruxOrigin', 'string');
  def(['--site-url'], 'siteUrl', 'string');
  def(['--report-max-age-hours'], 'reportMaxAgeHours', 'float', [1, 8760]);
  def(['--secrets-allowlist'], 'secretsAllowlistPath', 'string');
  def(['--secrets-max-commits'], 'secretsMaxCommits', 'int', [1, 10000000]);
  def(['--secrets-min-history-depth'], 'secretsMinHistoryDepth', 'int', [1, 1000000]);
  def(['--live'], 'live', 'bool');
  def(['--live-path'], 'livePaths', 'list');
  def(['--live-ca'], 'liveCaPath', 'string');
  def(['--live-bypass-header'], 'liveBypassHeader', 'string');
  def(['--sbom'], 'sbomPath', 'string');
  def(['--license-policy'], 'licensePolicyPath', 'string');
  def(['--html', '--report'], 'reportHtmlPath', 'string');
  def(['--sign'], 'sign', 'bool');
  def(['--offline'], 'offline', 'bool');
  def(['--json'], 'jsonOutput', 'bool');
  def(['--coverage'], 'coveragePath', 'string');
  def(['--require-coverage'], 'requireCoverage', 'bool');
  def(['--min-coverage'], 'minCoverage', 'float', [0, 100]);
  def(['--min-branch-coverage'], 'minBranchCoverage', 'float', [0, 100]);
  def(['--max-duplication'], 'maxDuplication', 'float', [0, 100]);
  def(['--max-complexity'], 'maxComplexity', 'int', [1, 100000]);
  def(['--image'], 'imageRef', 'string');
  def(['--iac-dir'], 'iacDir', 'string');
  def(['--intel-dir'], 'intelDir', 'string');
  def(['--package'], 'packagePath', 'string');
  def(['--max-rps'], 'maxRps', 'float', [0, 100]);
  def(['--max-p1'], 'maxP1', 'int', [0, 1000000]);
  def(['--max-p2'], 'maxP2', 'int', [0, 1000000]);
  def(['--block-kev'], 'blockKev', 'bool');
  def(['--max-epss'], 'maxEpss', 'float', [0, 1]);
  def(['--attest'], 'attest', 'bool');
  def(['--rekor'], 'rekor', 'bool');
  def(['--hermetic'], 'hermetic', 'bool');
  def(['--subject'], 'subjectPath', 'string');
  def(['--transparency'], 'transparencyPath', 'string');
  def(['--min-slsa'], 'minSlsaLevel', 'int', [1, 3]);
  def(['--require-provenance'], 'requireProvenance', 'bool');
  def(['--require-signed-attest', '--require-signed-attestation'], 'requireSignedAttest', 'bool');
  def(['--runtime-artifact'], 'runtimeArtifactPath', 'string');
  def(['--baseline'], 'baselinePath', 'string');
  def(['--snapshot'], 'snapshotPath', 'string');
  def(['--runtime-config'], 'runtimeConfigPath', 'string');
  return Object.freeze(specs);
})();

function defaultParsed() {
  const parsed = { command: null, errors: [] };
  for (const spec of Object.values(FLAG_SPECS)) {
    parsed[spec.key] = spec.kind === 'bool' ? false : (spec.kind === 'list' ? [] : null);
  }
  return parsed;
}

/** A value looks like another flag (so the previous flag is missing its value). */
function looksLikeFlag(value) {
  return typeof value === 'string' && /^--?[A-Za-z]/.test(value);
}

function parseArgs(args) {
  const parsed = defaultParsed();
  const seen = new Set();
  args = Array.isArray(args) ? args.map(String) : [];

  if (args.length === 0) return parsed;

  let start = 0;
  if (args[0] === '--help' || args[0] === '-h') {
    parsed.command = 'help';
    start = 1;
  } else if (args[0] === '--version' || args[0] === '-v') {
    parsed.command = 'version';
    start = 1;
  } else if (looksLikeFlag(args[0])) {
    parsed.errors.push(`Missing command before "${args[0]}".`);
    return parsed;
  } else {
    parsed.command = args[0];
    if (!COMMANDS.has(parsed.command)) {
      parsed.errors.push(`Unknown command: "${parsed.command}".`);
      return parsed;
    }
    start = 1;
  }

  for (let i = start; i < args.length; i++) {
    let arg = args[i];
    let inlineValue;
    if (arg === '--help' || arg === '-h') { parsed.command = 'help'; continue; }
    if (arg === '--version' || arg === '-v') { parsed.command = 'version'; continue; }

    if (arg.startsWith('--') && arg.includes('=')) {
      inlineValue = arg.slice(arg.indexOf('=') + 1);
      arg = arg.slice(0, arg.indexOf('='));
    }

    const spec = FLAG_SPECS[arg];
    if (!spec) {
      parsed.errors.push(looksLikeFlag(arg) ? `Unknown option: "${arg}".` : `Unexpected argument: "${arg}".`);
      continue;
    }

    if (spec.kind === 'bool') {
      if (inlineValue !== undefined) {
        parsed.errors.push(`Option ${arg} does not take a value.`);
        continue;
      }
      parsed[spec.key] = true;
      continue;
    }

    let value = inlineValue;
    if (value === undefined) {
      const next = args[i + 1];
      if (next === undefined || looksLikeFlag(next)) {
        parsed.errors.push(`Option ${arg} requires a value.`);
        continue;
      }
      value = next;
      i++;
    }
    if (value === '') {
      parsed.errors.push(`Option ${arg} requires a non-empty value.`);
      continue;
    }
    if (spec.kind === 'list') {
      if (parsed[spec.key].includes(value)) {
        parsed.errors.push(`Option ${arg} was given the same value twice: "${value}".`);
      } else {
        parsed[spec.key].push(value);
      }
      continue;
    }
    if (seen.has(spec.key)) {
      parsed.errors.push(`Option ${arg} was given more than once.`);
      continue;
    }
    seen.add(spec.key);

    if (spec.kind === 'string') {
      parsed[spec.key] = value;
    } else if (spec.kind === 'level') {
      const level = value.trim().toUpperCase();
      if (!gate.VALID_GATE_LEVELS.includes(level)) {
        parsed.errors.push(`Invalid gate level: "${value}". Valid levels: ${gate.VALID_GATE_LEVELS.join(', ')}.`);
      } else {
        parsed[spec.key] = level;
      }
    } else if (spec.kind === 'float' || spec.kind === 'int') {
      const re = spec.kind === 'int' ? /^-?\d+$/ : /^-?(\d+(\.\d*)?|\.\d+)$/;
      const num = re.test(value.trim()) ? Number(value.trim()) : NaN;
      const [lo, hi] = spec.range || [-Infinity, Infinity];
      if (!Number.isFinite(num) || num < lo || num > hi) {
        parsed.errors.push(`Option ${arg} expects ${spec.kind === 'int' ? 'an integer' : 'a number'} between ${lo} and ${hi}, got "${value}".`);
      } else {
        parsed[spec.key] = num;
      }
    }
  }

  return parsed;
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

function cliError(message) {
  console.error(`[CLI ERROR] ${message}`);
  return EXIT_CLI_ERROR;
}

function exitCodeForState(state) {
  if (state === 'PASSED') return EXIT_PASSED;
  if (state === 'BLOCKED') return EXIT_BLOCKED;
  return EXIT_HELD;
}

/** Only 0..3 are meaningful; anything else (undefined, strings, NaN, 7...) is a CLI error. */
function normalizeExitCode(code) {
  return (typeof code === 'number' && Number.isInteger(code) && code >= 0 && code <= 3) ? code : EXIT_CLI_ERROR;
}

function isRegularFile(p) {
  try { return fs.statSync(p).isFile(); } catch (e) { return false; }
}

function levelIndex(level) {
  return gate.VALID_GATE_LEVELS.indexOf(level);
}

function printConfigWarnings(config) {
  const src = config && config._config_source;
  if (!src) return;
  for (const w of (Array.isArray(src.warnings) ? src.warnings : [])) {
    console.error(`[CONFIG WARNING] ${w}`);
  }
}

function printEvidenceCompleteness(decision, extra = {}) {
  const ec = decision && decision.evidence_completeness;
  if (!ec) return;
  const pct = (v, d = 1) => (typeof v === 'number' ? (v * 100).toFixed(d) + '%' : 'n/a');
  const w = (v) => (typeof v === 'number' ? v.toFixed(2) : 'n/a');
  const unexecuted = Array.isArray(ec.unexecuted_controls) ? ec.unexecuted_controls.length : 0;
  const si = ec.scan_integrity;
  const integrity = !si ? 'MISSING' : (si.complete === true ? 'complete' : `INCOMPLETE (${(si.incomplete_reasons || []).join(', ') || 'unspecified'})`);
  console.error(`[EVIDENCE] applicable coverage ${pct(ec.applicable_coverage_ratio)} (level minimum ${pct(ec.minimum_applicable_coverage_ratio, 0)}): measured ${w(ec.measured_weight)} / applicable ${w(ec.applicable_weight)}; ` +
    `nominal ${w(ec.nominal_weight)} (${pct(ec.nominal_coverage_ratio)} of nominal); N/A excluded ${w(ec.na_excluded_weight)} (cap ${pct(ec.max_na_exclusion_ratio, 0)})${ec.na_cap_exceeded ? ' CAP EXCEEDED' : ''}; ` +
    `unexecuted controls: ${unexecuted}; scan integrity: ${integrity}`);
  for (const p of (Array.isArray(ec.na_provenance) ? ec.na_provenance : [])) console.error(`[EVIDENCE] N/A ${p.control_id} excluded (${p.producer}): ${p.na_reason}`);
  for (const r of (Array.isArray(ec.na_rejected) ? ec.na_rejected : [])) console.error(`[EVIDENCE] N/A ${r.control_id} counted as unmeasured (${r.reason})`);
  if (ec.security_data && ec.security_data.required) {
    const miss = ec.security_data.missing || [];
    console.error(`[EVIDENCE] security/data controls executed: ${(ec.security_data.controls || []).length - miss.length}/${(ec.security_data.controls || []).length}${miss.length ? `; missing: ${miss.join(', ')}` : ''}`);
  }
  const planLines = gate.formatCoveragePlan(ec);
  if (planLines.length) {
    const need = ec.coverage_plan && ec.coverage_plan.weight_needed_for_floor > 0 ? ` (${w(ec.coverage_plan.weight_needed_for_floor)} more measured weight needed for the floor)` : '';
    console.error(`[COVERAGE PLAN] ${ec.unmeasured_controls.length} unmeasured control(s)${need}; each line: how to produce it -> controls:`);
    for (const line of planLines) console.error(`[COVERAGE PLAN]   ${line}`);
  }
  if (decision.dependency_summary) {
    const ds = decision.dependency_summary;
    console.error(`[EVIDENCE] dependency audit: ${ds.audit_status}; vulnerabilities: ${ds.vulnerabilities}; critical: ${ds.critical}`);
  } else if (extra.dependencyAudit) {
    console.error(`[EVIDENCE] dependency audit: ${extra.dependencyAudit.status}${extra.dependencyAudit.reason ? ` (${extra.dependencyAudit.reason})` : ''}`);
  }
}

/** Operator flags -> tighten-only policy override (the engine merges it on the ratified matrix). */
function buildPolicyOverrideFromFlags(args, config = {}) {
  const qualityRulesOverride = {};
  if (args.requireCoverage || config.require_coverage) qualityRulesOverride.require_coverage = true;
  if (args.minCoverage !== null) qualityRulesOverride.min_line_coverage = args.minCoverage;
  else if (config.min_coverage !== undefined) qualityRulesOverride.min_line_coverage = config.min_coverage;
  if (args.minBranchCoverage !== null) qualityRulesOverride.min_branch_coverage = args.minBranchCoverage;
  else if (config.min_branch_coverage !== undefined) qualityRulesOverride.min_branch_coverage = config.min_branch_coverage;
  if (args.maxDuplication !== null) qualityRulesOverride.max_duplication_pct = args.maxDuplication;
  else if (config.max_duplication !== undefined) qualityRulesOverride.max_duplication_pct = config.max_duplication;
  if (args.maxComplexity !== null) qualityRulesOverride.max_complexity = args.maxComplexity;
  else if (config.max_complexity !== undefined) qualityRulesOverride.max_complexity = config.max_complexity;

  const supplyChainRulesOverride = {};
  if (args.maxRps !== null) supplyChainRulesOverride.max_risk_priority_score = args.maxRps;
  if (args.maxP1 !== null) supplyChainRulesOverride.max_p1_cves = args.maxP1;
  if (args.maxP2 !== null) supplyChainRulesOverride.max_p2_cves = args.maxP2;
  if (args.blockKev) supplyChainRulesOverride.block_cisa_kev_active = true;
  if (args.maxEpss !== null) supplyChainRulesOverride.max_epss_score = args.maxEpss;

  const provenanceRulesOverride = {};
  if (args.requireProvenance) provenanceRulesOverride.require_build_provenance = true;
  if (args.requireSignedAttest) provenanceRulesOverride.require_signed_attestation = true;
  if (args.hermetic) provenanceRulesOverride.require_hermetic_build = true;
  if (args.minSlsaLevel !== null) provenanceRulesOverride.min_slsa_level = args.minSlsaLevel;
  if (args.rekor) provenanceRulesOverride.require_transparency_log = true;

  let policyOverride = null;
  if (Object.keys(qualityRulesOverride).length || Object.keys(supplyChainRulesOverride).length || Object.keys(provenanceRulesOverride).length) {
    policyOverride = { provenance: 'OPERATOR_CLI_FLAGS' };
    if (Object.keys(qualityRulesOverride).length) policyOverride.quality_rules = qualityRulesOverride;
    if (Object.keys(supplyChainRulesOverride).length) policyOverride.supply_chain_rules = supplyChainRulesOverride;
    if (Object.keys(provenanceRulesOverride).length) policyOverride.provenance_rules = provenanceRulesOverride;
  }
  return policyOverride;
}

/** Merges two tighten-only overrides (both are applied tighten-only on the ratified policy). */
function mergeOverrides(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  return gate.tightenPolicy(a, b);
}

/** Loads an operator-supplied public verification key (PEM; a private key yields its public half). */
function loadOperatorPublicKey(keyPath) {
  if (!isRegularFile(keyPath)) throw new Error(`Key file not found: ${keyPath}`);
  return loadKey(keyPath).publicKeyPem;
}

/** Initializes the CISA KEV catalog; failures are recorded, never swallowed. */
async function initializeKev(kevAdapter, offline) {
  try {
    await kevAdapter.initialize({ offline });
    return { catalog_available: true, error: null };
  } catch (err) {
    const message = (err && err.message) || String(err);
    console.error(`[SUPPLY CHAIN] CISA KEV catalog unavailable: ${message}`);
    return { catalog_available: false, error: message.slice(0, 500) };
  }
}

const DEPENDENCY_MANIFESTS = ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml'];

/**
 * Runs the dependency audit for the scanned target and returns
 * { audit: {status, tool, reason}, vulnerabilities: [], findings: [] }.
 * status: PASS | FAIL | N/A | INCONCLUSIVE | UNEXECUTED. Every error is INCONCLUSIVE (never PASS).
 */
async function runDependencyAudit(targetDir, { offline, kevAdapter, epssAdapter }) {
  const lstatOrNull = (p) => { try { return fs.lstatSync(p); } catch (e) { return null; } };
  const present = DEPENDENCY_MANIFESTS.filter(name => lstatOrNull(path.join(targetDir, name)));
  const result = (status, reason, tool = null, vulnerabilities = [], findings = []) => ({
    audit: { status, tool, reason }, vulnerabilities, findings
  });

  if (present.length === 0) {
    return result('N/A', 'No dependency manifest found in the scanned target.');
  }

  const lockName = present.includes('npm-shrinkwrap.json') ? 'npm-shrinkwrap.json'
    : (present.includes('package-lock.json') ? 'package-lock.json' : null);
  if (!lockName) {
    if (present.includes('yarn.lock') || present.includes('pnpm-lock.yaml')) {
      return result('INCONCLUSIVE', `Unsupported lockfile format (${present.filter(n => n.endsWith('.lock') || n.endsWith('.yaml')).join(', ')}); dependency versions could not be audited.`);
    }
    return result('INCONCLUSIVE', 'package.json without a lockfile: resolved dependency versions are unknown and cannot be audited.');
  }

  const lockPath = path.join(targetDir, lockName);
  const lst = lstatOrNull(lockPath);
  if (!lst || !lst.isFile()) {
    return result('INCONCLUSIVE', `${lockName} is not a regular file (symlinks are not followed).`, 'OSV.dev');
  }
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  } catch (err) {
    return result('INCONCLUSIVE', `${lockName} is malformed: ${err.message}`, 'OSV.dev');
  }
  if (!lock || typeof lock !== 'object' || (typeof lock.packages !== 'object' && typeof lock.dependencies !== 'object')) {
    return result('INCONCLUSIVE', `${lockName} has no recognizable "packages"/"dependencies" structure.`, 'OSV.dev');
  }

  // The lockfile must cover every dependency the manifest declares; an out-of-sync lockfile would
  // let undeclared (and unaudited) versions be installed at build time.
  const manifestPath = path.join(targetDir, 'package.json');
  const mst = lstatOrNull(manifestPath);
  if (mst) {
    if (!mst.isFile()) return result('INCONCLUSIVE', 'package.json is not a regular file (symlinks are not followed).', 'OSV.dev');
    let manifest;
    try { manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')); } catch (err) {
      return result('INCONCLUSIVE', `package.json is malformed: ${err.message}`, 'OSV.dev');
    }
    const declared = new Set();
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      const deps = manifest && manifest[field];
      if (deps && typeof deps === 'object') for (const name of Object.keys(deps)) declared.add(name);
    }
    const locked = (name) => (lock.packages && Object.prototype.hasOwnProperty.call(lock.packages, `node_modules/${name}`)) ||
      (lock.dependencies && Object.prototype.hasOwnProperty.call(lock.dependencies, name));
    const missing = [...declared].filter(name => !locked(name)).sort();
    if (missing.length > 0) {
      return result('INCONCLUSIVE', `${lockName} is out of sync with package.json: ${missing.length} declared dependenc${missing.length === 1 ? 'y is' : 'ies are'} not locked (${missing.slice(0, 10).join(', ')}${missing.length > 10 ? ', …' : ''}).`, 'OSV.dev');
    }
  }

  const osvAdapter = new gate.OsvAdapter();
  const queries = osvAdapter.extractLockfileQueries(lockPath);
  if (queries.length === 0) {
    return result('PASS', `${lockName} declares no third-party dependencies.`, 'OSV.dev');
  }
  if (offline) {
    return result('INCONCLUSIVE', `Offline mode: no local advisory source for ${queries.length} locked dependencies.`, 'OSV.dev');
  }

  let osvRes;
  try {
    osvRes = await osvAdapter.scanLockfile(lockPath);
  } catch (err) {
    return result('INCONCLUSIVE', `OSV adapter error: ${(err && err.message) || err}`, 'OSV.dev');
  }
  const status = osvRes && typeof osvRes.adapter_status === 'string' ? osvRes.adapter_status.toUpperCase() : 'INCONCLUSIVE';
  const findings = (osvRes && Array.isArray(osvRes.findings)) ? osvRes.findings : [];
  if (status !== 'PASS' && status !== 'FAIL') {
    return result('INCONCLUSIVE', (osvRes && osvRes.error) ? `OSV audit inconclusive: ${osvRes.error}` : `OSV adapter returned "${status}".`, 'OSV.dev', [], findings);
  }
  if (status === 'FAIL' && findings.length === 0) {
    return result('INCONCLUSIVE', 'OSV adapter reported FAIL without any vulnerability detail.', 'OSV.dev');
  }

  const vulnerabilities = [];
  for (const f of findings) {
    const details = (f && f.details) || {};
    const aliases = Array.isArray(details.aliases) ? details.aliases : [];
    const ruleId = (f && typeof f.rule_id === 'string') ? f.rule_id : (details.id || 'UNKNOWN');
    const cveId = aliases.find(a => typeof a === 'string' && a.startsWith('CVE-')) || (ruleId.startsWith('CVE-') ? ruleId : null);
    let kevRes = { in_kev: false };
    let epssInfo = { epss: 0.001, percentile: 0.0 };
    if (cveId) {
      kevRes = kevAdapter.lookup(cveId) || { in_kev: false };
      const batch = await epssAdapter.lookupBatch([cveId], { offline });
      epssInfo = batch.get(cveId.toUpperCase()) || epssInfo;
    }
    const severity = typeof f.severity === 'string' ? f.severity.toUpperCase() : 'UNKNOWN';
    const rps = gate.calculateRiskPriority({
      cvss_score: undefined,
      severity,
      epss_score: epssInfo.epss,
      in_cisa_kev: kevRes.in_kev === true,
      context: { scope: 'runtime', transitive: false },
      has_fix: true
    });
    vulnerabilities.push({
      id: cveId || ruleId,
      package: details.package || 'unknown',
      severity,
      epss: epssInfo,
      cisa_kev: { ...kevRes, in_kev: kevRes.in_kev === true },
      risk_priority: rps
    });
  }
  return result(status, status === 'PASS'
    ? (vulnerabilities.length ? `No high/critical advisories (${vulnerabilities.length} lower-severity).` : 'No known advisories.')
    : `${vulnerabilities.length} advisory(ies) reported.`, 'OSV.dev', vulnerabilities, findings);
}

/** Marks the scan as incomplete for `reason` (the engine turns this into a non-pass). */
function addIntegrityProblem(scanIntegrity, reason) {
  scanIntegrity.complete = false;
  if (!Array.isArray(scanIntegrity.incomplete_reasons)) scanIntegrity.incomplete_reasons = [];
  if (!scanIntegrity.incomplete_reasons.includes(reason)) scanIntegrity.incomplete_reasons.push(reason);
}

/**
 * Resolves the scan level: --level, else an OPERATOR --config default_level. A target-repository
 * config may only raise the level. Never an implicit default.
 */
function resolveScanLevel(args, config) {
  const src = (config && config._config_source) || {};
  let level = null;
  let source = null;
  if (args.level) {
    level = args.level;
    source = '--level';
  } else if (src.type === 'explicit' && src.path) {
    let raw = null;
    try { raw = JSON.parse(fs.readFileSync(src.path, 'utf8')); } catch (e) { raw = null; }
    if (raw && typeof raw.default_level === 'string' && gate.VALID_GATE_LEVELS.includes(raw.default_level)) {
      level = raw.default_level;
      source = `--config default_level (${src.path})`;
    }
  }
  if (!level) return { level: null, source: null };
  if (src.type === 'target-repository' && gate.VALID_GATE_LEVELS.includes(config.default_level) &&
      levelIndex(config.default_level) > levelIndex(level)) {
    console.error(`[CASTLE GATE] Scanned repository config raises the gate level ${level} -> ${config.default_level} (tighten-only).`);
    level = config.default_level;
    source += ' + target-repository tightening';
  }
  return { level, source };
}

function buildReevaluationPackage({ execution, targetSystem, level, commitSha, gateEvidence, qualityEvidence, supplyChainEvidence, provenanceEvidence, privateKeyPem }) {
  const payload = {
    schema_version: REEVALUATION_PACKAGE_SCHEMA,
    package_id: (execution.evidence_package && execution.evidence_package.package_id) || `EVP-${Date.now()}`,
    timestamp: new Date().toISOString(),
    target_system: { name: targetSystem.name, environment: targetSystem.environment },
    commit_sha: commitSha || null,
    gate_level: level,
    gate_state: execution.gate_decision.gate_state,
    cqs_result: execution.cqs_result,
    gate_evidence: gateEvidence || {},
    quality_evidence: qualityEvidence || null,
    supply_chain_evidence: supplyChainEvidence || null,
    provenance_evidence: provenanceEvidence || null
  };
  // JSON round-trip so the signed form is exactly what is written to disk.
  const normalized = JSON.parse(JSON.stringify(payload));
  const digest = crypto.createHash('sha256').update(canonicalize(normalized), 'utf8').digest('hex');
  return {
    ...normalized,
    integrity: {
      canonical_algorithm: 'RFC-8785-JCS',
      payload_sha256: digest,
      signed: true,
      signature: signPayload(normalized, privateKeyPem)
    }
  };
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

function cmdVersion(args) {
  if (args.jsonOutput) {
    console.log(JSON.stringify({
      castle_gate_version: gate.GATE_VERSION,
      cqs_specification_version: '1.1.0 (FROZEN)',
      policy_matrix_version: '1.0.0-ratified',
      probes: ['SecurityProbe', 'DomSemanticsProbe', 'MaintainabilityProbe', 'AstProbe', 'GitHistoryProbe', 'CastleDuplicationProbe'],
      supply_chain: ['CisaKevAdapter', 'EpssAdapter', 'ContainerAdapter', 'IacAdapter'],
      provenance: ['BuildProvenance', 'InTotoFactory', 'RekorClient', 'EvidenceLedger'],
      standards: ['RFC-8785-JCS', 'Ed25519-DSSE', 'in-toto-v1', 'SLSA-v1.0', 'SARIF-2.1.0', 'CycloneDX-1.5', 'SPDX-2.3']
    }, null, 2));
  } else {
    console.log(`Castle Gate Engine:   ${gate.GATE_VERSION}`);
    console.log(`CQS Specification:    1.1.0 (FROZEN)`);
    console.log(`Policy Matrix:        1.0.0-ratified`);
    console.log(`Supply Chain Sec:     CISA KEV, FIRST.org EPSS, Container Scanning, IaC Analysis`);
    console.log(`Provenance & Trust:   SLSA v1.0, in-toto Statement v1, DSSE (RFC 8785), Rekor Log`);
    console.log(`Standards Compliance: RFC 8785 JCS, Ed25519 DSSE, in-toto v1, SLSA v1.0, SARIF v2.1.0, CycloneDX v1.5, SPDX v2.3`);
  }
  return EXIT_PASSED;
}

function cmdKeygen(args) {
  const keyPair = generateKeyPair();
  const outDir = args.outputDir || (args.outPath ? path.dirname(args.outPath) : '.');
  const prefix = args.project ? String(args.project).replace(/[^A-Za-z0-9._-]/g, '_') : 'castle-gate';
  const privPath = path.join(outDir, `${prefix}-private.pem`);
  const pubPath = path.join(outDir, `${prefix}-public.pem`);
  if (fs.existsSync(privPath) || fs.existsSync(pubPath)) {
    return cliError(`Refusing to overwrite existing key files in ${outDir} (${path.basename(privPath)} / ${path.basename(pubPath)}).`);
  }

  saveKeyPair(keyPair, outDir, prefix);
  console.log('[KEYGEN SUCCESS] Ed25519 asymmetric key pair generated:');
  console.log(`  Private Key: ${privPath} (mode 0600 - protect securely!)`);
  console.log(`  Public Key:  ${pubPath}`);
  console.log(`  Key ID:      ${keyPair.keyId}`);
  return EXIT_PASSED;
}

function cmdKeyBackup(args) {
  const keyPath = args.keyPath || args.artifactPath;
  const passphrase = args.passphrase || process.env.CASTLE_KEY_PASSPHRASE;
  if (!keyPath || !isRegularFile(keyPath)) return cliError('Missing or invalid private key path (use --key <file.pem>).');
  if (!passphrase) return cliError('Missing --passphrase (or CASTLE_KEY_PASSPHRASE environment variable).');

  try {
    const loaded = loadKey(keyPath);
    if (loaded.type !== 'private') return cliError('Specified key is not a private key.');
    const backup = createKeyBackup(loaded.privateKeyPem, passphrase);
    const outPath = args.outPath || path.join(path.dirname(keyPath), `key-backup-${backup.key_id.replace(':', '_')}.enc.json`);
    saveKeyBackupToFile(backup, outPath);
    console.log(`[KEY BACKUP SUCCESS] Encrypted backup saved to: ${outPath}`);
    console.log(`  Key ID: ${backup.key_id}`);
    console.log(`  Cipher: ${backup.crypto_params.cipher} (${backup.crypto_params.iterations} iterations)`);
    return EXIT_PASSED;
  } catch (err) {
    console.error(`[CLI ERROR] Backup failed: ${err.message}`);
    return EXIT_BLOCKED;
  }
}

function cmdKeyRestore(args) {
  const backupPath = args.keyPath || args.artifactPath;
  const passphrase = args.passphrase || process.env.CASTLE_KEY_PASSPHRASE;
  if (!backupPath || !isRegularFile(backupPath)) return cliError('Missing or invalid backup file path (use --key <backup.enc.json>).');
  if (!passphrase) return cliError('Missing --passphrase (or CASTLE_KEY_PASSPHRASE environment variable).');

  try {
    const restored = restoreKeyBackup(backupPath, passphrase);
    const outPath = args.outPath || path.join(path.dirname(backupPath), `restored-${restored.keyId.replace(':', '_')}-private.pem`);
    fs.writeFileSync(outPath, restored.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
    console.log(`[KEY RESTORE SUCCESS] Private key restored successfully to: ${outPath}`);
    console.log(`  Key ID:     ${restored.keyId}`);
    console.log(`  Public Key: ${restored.publicKeyPem.split('\n')[1]}...`);
    return EXIT_PASSED;
  } catch (err) {
    console.error(`[CLI ERROR] Restore failed: ${err.message}`);
    return EXIT_BLOCKED;
  }
}

function cmdVerify(args) {
  const isCertCommand = args.command === 'verify-cert';
  const targetFile = args.artifactPath || args.certificatePath;
  if (!targetFile) return cliError('Missing --cert or --artifact argument.');
  if (!isRegularFile(targetFile)) return cliError(`Certificate or artifact file not found: ${targetFile}`);

  let artifactType = args.artifactType || 'release-certificate';
  if (isCertCommand && args.artifactType) {
    const normalized = require('../verifier/castle-verify').normalizeArtifactType(args.artifactType);
    if (normalized !== 'release-certificate') {
      return cliError(`verify-cert only checks release certificates; use "castle-gate verify --type ${args.artifactType}" for other artifacts.`);
    }
  }
  if (!require('../verifier/castle-verify').normalizeArtifactType(artifactType)) {
    return cliError(`Unknown --type "${artifactType}". Expected release-certificate, evidence, runtime-snapshot or attestation.`);
  }
  if (isCertCommand) artifactType = 'release-certificate';
  if (args.sarifPaths.length > 1) return cliError('verify binds exactly one SARIF report; --sarif was given more than once.');

  let pubKeyPem = null;
  if (args.keyPath) {
    try {
      pubKeyPem = loadOperatorPublicKey(args.keyPath);
    } catch (e) {
      return cliError(`Failed to load key: ${e.message}`);
    }
  }
  for (const [flag, p] of [['--trust-anchor', args.trustAnchorPath], ['--revocations', args.revocationsPath], ['--revocation-key', args.revocationKeyPath]]) {
    if (p && !isRegularFile(p)) return cliError(`${flag} file not found: ${p}`);
  }

  const verification = verifyAssuranceArtifact({
    artifactPath: targetFile,
    artifactType,
    publicKeyPem: pubKeyPem,
    trustAnchorPath: args.trustAnchorPath,
    requireTrustAnchor: args.requireTrustAnchor,
    revocationManifestPath: args.revocationsPath,
    revocationAuthorityKeyPath: args.revocationKeyPath,
    requireRevocationCheck: args.requireRevocationCheck,
    expectedCommit: args.commit,
    expectedPolicyHash: args.expectedPolicyHash,
    reportHtmlPath: args.reportHtmlPath,
    sarifPath: args.sarifPaths.length ? args.sarifPaths[0] : null,
    sbomPath: args.sbomPath,
    subjectPath: args.subjectPath,
    transparencyReceiptPath: args.transparencyPath
  });

  if (args.jsonOutput) {
    console.log(JSON.stringify(verification, null, 2));
  }
  if (verification.status === 'VALID') {
    const md = verification.metadata || {};
    if (md.release_authorized === true) {
      if (!args.jsonOutput) console.log(`[CERTIFICATE VALID] ${md.evaluation_id || targetFile} authorized for release on "${md.target_project || 'target'}" (${md.environment || 'production'}).`);
    } else if (!args.jsonOutput) {
      console.log(`[ARTIFACT VALID] ${targetFile} is an authentic ${md.artifact_type || artifactType}; it is NOT a release authorization.`);
    }
    return EXIT_PASSED;
  }
  console.error(`[${artifactType === 'release-certificate' ? 'CERTIFICATE' : 'ARTIFACT'} INVALID] ${(verification.details || []).join('; ')}`);
  return EXIT_BLOCKED;
}

async function cmdReevaluate(args) {
  const pkgPath = args.packagePath || args.evidencePath || args.artifactPath;
  if (!pkgPath || !isRegularFile(pkgPath)) return cliError('Missing or invalid reevaluation package path (--package <reevaluation-package.json>).');
  if (!args.level) return cliError('reevaluate requires an explicit --level (C1..C6); the policy never comes from the package.');
  if (!args.keyPath && !args.trustAnchorPath) {
    return cliError('reevaluate requires an operator verification key (--key <public.pem>) or --trust-anchor; unsigned or self-asserted packages are never trusted.');
  }
  let pubKeyPem = null;
  if (args.keyPath) {
    try { pubKeyPem = loadOperatorPublicKey(args.keyPath); } catch (e) { return cliError(`Failed to load key: ${e.message}`); }
  }
  for (const [flag, p] of [['--trust-anchor', args.trustAnchorPath], ['--revocations', args.revocationsPath], ['--revocation-key', args.revocationKeyPath]]) {
    if (p && !isRegularFile(p)) return cliError(`${flag} file not found: ${p}`);
  }

  // Read once; verify exactly these bytes (no TOCTOU between verification and use).
  const bytes = fs.readFileSync(pkgPath);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'castle-reeval-'));
  let verification;
  try {
    const tmpFile = path.join(tmpDir, 'package.json');
    fs.writeFileSync(tmpFile, bytes, { mode: 0o600 });
    verification = verifyAssuranceArtifact({
      artifactPath: tmpFile,
      artifactType: 'evidence',
      publicKeyPem: pubKeyPem,
      trustAnchorPath: args.trustAnchorPath,
      requireTrustAnchor: args.requireTrustAnchor,
      revocationManifestPath: args.revocationsPath,
      revocationAuthorityKeyPath: args.revocationKeyPath,
      requireRevocationCheck: args.requireRevocationCheck,
      expectedCommit: args.commit || undefined
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  if (!verification || verification.status !== 'VALID') {
    console.error(`[REEVALUATION REJECTED] Package signature/integrity could not be verified against the operator key: ${((verification && verification.details) || []).join('; ')}`);
    return EXIT_BLOCKED;
  }

  let pkgData;
  try {
    pkgData = JSON.parse(bytes.toString('utf8'));
  } catch (e) {
    return cliError(`Failed to parse reevaluation package JSON: ${e.message}`);
  }
  if (pkgData.schema_version !== REEVALUATION_PACKAGE_SCHEMA) {
    return cliError(`Package schema "${pkgData.schema_version}" is not a reevaluation package (${REEVALUATION_PACKAGE_SCHEMA}); scan with --key writes ${REEVALUATION_PACKAGE_FILE}.`);
  }
  const cqsResult = pkgData.cqs_result;
  if (!cqsResult || typeof cqsResult !== 'object' || !cqsResult.summary || typeof cqsResult.summary !== 'object' ||
      !Array.isArray(cqsResult.domains) || !cqsResult.gate_breakers || !Array.isArray(cqsResult.gate_breakers.evaluated_gates)) {
    return cliError('Reevaluation package carries no complete CQS result; a CQS verdict is never fabricated.');
  }
  if (pkgData.policy_override || pkgData.policy_applied) {
    console.error('[REEVALUATION] Ignoring policy embedded in the package; policy comes only from --level and operator flags.');
  }

  const level = args.level;
  const cache = new gate.SupplyChainCache({ offline: args.offline, intelDir: args.intelDir });
  const kevAdapter = new gate.CisaKevAdapter({ offline: args.offline, intelDir: args.intelDir });
  const epssAdapter = new gate.EpssAdapter({ offline: args.offline, intelDir: args.intelDir });
  const kevState = await initializeKev(kevAdapter, args.offline);

  const existingSupplyChain = (pkgData.supply_chain_evidence && typeof pkgData.supply_chain_evidence === 'object') ? pkgData.supply_chain_evidence : {};
  const existingVulns = Array.isArray(existingSupplyChain.vulnerabilities) ? existingSupplyChain.vulnerabilities : [];
  const reevaluatedVulns = [];

  for (const v of existingVulns) {
    const cveId = v && typeof v.id === 'string' ? v.id : null;
    const kevRes = cveId ? (kevAdapter.lookup(cveId) || { in_kev: false }) : { in_kev: false };
    const epssScores = cveId ? await epssAdapter.lookupBatch([cveId], { offline: args.offline }) : new Map();
    const epssInfo = (cveId && epssScores.get(cveId.toUpperCase())) || v.epss || { epss: 0.001, percentile: 0.0 };
    const priorKev = v.cisa_kev && v.cisa_kev.in_kev === true;

    const numericCvss = typeof v.cvss_score === 'number' ? v.cvss_score
      : (v.cvss && typeof v.cvss.base_score === 'number' ? v.cvss.base_score : (typeof v.severity === 'number' ? v.severity : undefined));
    const rps = gate.calculateRiskPriority({
      cvss_score: numericCvss,
      severity: typeof v.severity === 'string' ? v.severity : 'MEDIUM',
      epss_score: typeof epssInfo.epss === 'number' ? epssInfo.epss : epssInfo.score,
      in_cisa_kev: kevRes.in_kev === true || priorKev,
      context: v.context || { scope: 'runtime', transitive: false },
      has_fix: v.has_fix !== false
    });

    reevaluatedVulns.push({
      ...v,
      epss: { score: typeof epssInfo.epss === 'number' ? epssInfo.epss : epssInfo.score, percentile: epssInfo.percentile, date: epssInfo.date },
      // KEV status only ratchets up: a vulnerability once known exploited stays exploited.
      cisa_kev: { ...kevRes, in_kev: kevRes.in_kev === true || priorKev },
      risk_priority: rps
    });
  }

  const updatedSupplyChainEvidence = {
    ...existingSupplyChain,
    vulnerabilities: reevaluatedVulns,
    cisa_kev: {
      ...(existingSupplyChain.cisa_kev || {}),
      catalog_available: kevState.catalog_available,
      kev_active_count: reevaluatedVulns.filter(v => v.cisa_kev && v.cisa_kev.in_kev).length,
      error: kevState.error
    },
    intelligence_sources: {
      reevaluated_at: new Date().toISOString(),
      freshness_status: cache.checkFreshness(new Date().toISOString(), 24),
      offline_mode: args.offline
    }
  };

  const gateEvidence = (pkgData.gate_evidence && typeof pkgData.gate_evidence === 'object') ? pkgData.gate_evidence : {};
  const newDecision = gate.evaluateGateDecision({
    cqs_evaluation_result: cqsResult,
    gate_level: level,
    policy_override: buildPolicyOverrideFromFlags(args),
    scan_integrity: gateEvidence.scan_integrity !== undefined ? gateEvidence.scan_integrity : null,
    quality_evidence: pkgData.quality_evidence || null,
    supply_chain_evidence: updatedSupplyChainEvidence,
    provenance_evidence: pkgData.provenance_evidence || null
  });

  if (args.jsonOutput) {
    console.log(JSON.stringify({
      reevaluated_at: new Date().toISOString(),
      gate_level: level,
      package_id: pkgData.package_id || null,
      signing_key_id: verification.metadata && verification.metadata.trust_chain ? verification.metadata.trust_chain.signing_key_id : null,
      previous_state: pkgData.gate_state || 'UNKNOWN',
      new_state: newDecision.gate_state,
      blockers: newDecision.blockers,
      supply_chain_summary: newDecision.supply_chain_summary,
      evidence_completeness: newDecision.evidence_completeness
    }, null, 2));
  } else {
    console.log(`\n=== CASTLE GATE CONTINUOUS REEVALUATION [${level}] ===`);
    console.log(`Package ID:      ${pkgData.package_id || pkgPath}`);
    console.log(`Previous State:  ${pkgData.gate_state || 'UNKNOWN'}`);
    console.log(`New Gate State:  ${newDecision.gate_state}`);
    if (newDecision.supply_chain_summary) {
      const sc = newDecision.supply_chain_summary;
      console.log(`Total Vulns:     ${sc.total_vulnerabilities}`);
      console.log(`P1 Immediate:    ${sc.p1_immediate_count}`);
      console.log(`P2 High:         ${sc.p2_high_count}`);
      console.log(`CISA KEV Active: ${sc.cisa_kev_active_count}`);
      console.log(`Max Risk Score:  ${sc.max_risk_priority_score}`);
    }
    if (newDecision.blockers.length > 0) {
      console.log('\nBLOCKERS:');
      newDecision.blockers.forEach((b, idx) => {
        console.log(`  ${idx + 1}. [${b.code || b.type}] ${b.details}`);
      });
    }
    console.log('======================================================\n');
  }
  printEvidenceCompleteness(newDecision);

  return exitCodeForState(newDecision.gate_state);
}

function cmdVerifyRuntime(args) {
  const baselinePath = args.baselinePath || args.certificatePath;
  if (!baselinePath || !isRegularFile(baselinePath)) {
    return cliError('Missing or invalid authorized baseline certificate (use --baseline <release-certificate.json>).');
  }

  const resolvedBaseline = gate.resolveAuthorizedBaseline(baselinePath, { allow_unverified_caller: true });
  if (!resolvedBaseline.valid && resolvedBaseline.status === 'INVALID') {
    return cliError(`Authorized baseline validation failed: ${resolvedBaseline.error}`);
  }

  const baseline = resolvedBaseline.baseline_artifact || JSON.parse(fs.readFileSync(baselinePath, 'utf8'));

  let snapshot;
  if (args.snapshotPath) {
    if (!isRegularFile(args.snapshotPath)) return cliError(`Snapshot file not found: ${args.snapshotPath}`);
    try {
      snapshot = JSON.parse(fs.readFileSync(args.snapshotPath, 'utf8'));
    } catch (err) {
      return cliError(`Failed to parse snapshot JSON: ${err.message}`);
    }
  } else {
    let targetConfig = {};
    if (args.runtimeConfigPath) {
      if (!isRegularFile(args.runtimeConfigPath)) return cliError(`Runtime config file not found: ${args.runtimeConfigPath}`);
      try {
        targetConfig = JSON.parse(fs.readFileSync(args.runtimeConfigPath, 'utf8'));
      } catch (e) {
        return cliError(`Failed to parse runtime config JSON: ${e.message}`);
      }
    }
    snapshot = gate.createRuntimeSnapshot({
      artifact: args.runtimeArtifactPath || args.artifactPath,
      container: args.imageRef,
      config: targetConfig,
      certificate: baseline,
      environment: args.env || (baseline.target_system && baseline.target_system.environment)
    });
  }

  const comparison = gate.compareRuntimeState(resolvedBaseline, snapshot);

  if (args.jsonOutput) {
    console.log(JSON.stringify({
      status: comparison.status,
      drift_detected: comparison.drift_detected,
      overall_severity: comparison.overall_drift_severity,
      diff_summary: comparison.diff_summary,
      findings: comparison.findings,
      snapshot: snapshot
    }, null, 2));
  } else {
    console.log('================================================================');
    console.log('Castle Gate — Runtime Verification & Drift Report');
    console.log('================================================================');
    console.log(`Baseline Certificate:  ${baseline.certificate_id || 'UNKNOWN'}`);
    console.log(`Target Workload:       ${snapshot.target_system ? snapshot.target_system.name : 'unknown'} (${snapshot.target_system ? snapshot.target_system.environment : 'unknown'})`);
    console.log(`Observed Timestamp:    ${snapshot.observed_at}`);
    console.log('----------------------------------------------------------------');
    console.log(`Artifact Identity:     ${comparison.diff_summary.artifact ? comparison.diff_summary.artifact.status : 'N/A'}`);
    console.log(`Container Image:       ${comparison.diff_summary.container ? comparison.diff_summary.container.status : 'N/A'}`);
    console.log(`Configuration:         ${comparison.diff_summary.configuration ? comparison.diff_summary.configuration.status : 'N/A'}`);
    console.log(`Environment:           ${comparison.diff_summary.environment ? comparison.diff_summary.environment.status : 'N/A'}`);
    console.log('----------------------------------------------------------------');
    console.log(`OVERALL STATUS:        [${comparison.status}] (Severity: ${comparison.overall_drift_severity})`);
    console.log('================================================================');
  }

  return comparison.drift_detected ? EXIT_BLOCKED : EXIT_PASSED;
}

async function cmdScan(args, hooks) {
  const targetDir = args.scanDir || '.';
  let targetStat;
  try { targetStat = fs.statSync(targetDir); } catch (e) { targetStat = null; }
  if (!targetStat) return cliError(`Target scan directory not found: ${targetDir}`);
  if (!targetStat.isDirectory()) return cliError(`Target scan path is not a directory: ${targetDir}`);

  let config;
  try {
    config = loadCastleGateConfig(targetDir, args.configPath);
  } catch (err) {
    return cliError(`Configuration error: ${err.message}`);
  }
  printConfigWarnings(config);

  const { level, source: levelSource } = resolveScanLevel(args, config);
  if (!level) {
    return cliError(`scan requires an explicit gate level: pass --level C1..C6 (or an operator --config with default_level). There is no implicit default.`);
  }
  console.error(`[CASTLE GATE] Gate level ${level} (source: ${levelSource}).`);

  // Signing: never with a throwaway key.
  if (args.sign && !args.keyPath) return cliError('--sign requires --key <private.pem>; Castle Gate never signs with a throwaway key.');
  if (args.attest && !args.keyPath) return cliError('--attest requires --key <private.pem>; attestations are never signed with a throwaway key.');
  let privateKeyPem = null;
  let publicKeyPem = null;
  if (args.keyPath) {
    if (!isRegularFile(args.keyPath)) return cliError(`Signing key not found: ${args.keyPath}`);
    let loaded;
    try { loaded = loadKey(args.keyPath); } catch (e) { return cliError(`Failed to load signing key: ${e.message}`); }
    if (loaded.type !== 'private') return cliError('scan --key must be an Ed25519 PRIVATE key (public keys are for verification).');
    privateKeyPem = loaded.privateKeyPem;
    publicKeyPem = loaded.publicKeyPem;
  }
  if (args.pubkeyPath) {
    if (!privateKeyPem) return cliError('--pubkey is only meaningful together with --key <private.pem>.');
    let pub;
    try { pub = loadOperatorPublicKey(args.pubkeyPath); } catch (e) { return cliError(`Failed to load --pubkey: ${e.message}`); }
    if (deriveKeyId(pub) !== deriveKeyId(publicKeyPem)) return cliError('--pubkey does not correspond to the --key private key.');
  }

  // Governed waivers and the operator-only Approver Trust Ring.
  let waivers = [];
  if (args.waiversPath) {
    if (!isRegularFile(args.waiversPath)) return cliError(`Waiver file not found: ${args.waiversPath}`);
    try {
      const waiverData = JSON.parse(fs.readFileSync(args.waiversPath, 'utf8'));
      waivers = Array.isArray(waiverData) ? waiverData : [waiverData];
    } catch (e) {
      return cliError(`Malformed waiver file: ${e.message}`);
    }
  }
  let trustRing = null;
  if (args.trustRingPath) {
    if (!isRegularFile(args.trustRingPath)) return cliError(`Trust ring file not found: ${args.trustRingPath}`);
    try {
      trustRing = resolveApproverTrustRing(path.resolve(args.trustRingPath));
    } catch (e) {
      return cliError(`Invalid approver trust ring: ${e.message}`);
    }
    if (!trustRing) return cliError(`Invalid approver trust ring: ${args.trustRingPath}`);
  }
  if (waivers.length > 0 && !trustRing) {
    console.error(`[WAIVERS] ${waivers.length} waiver(s) supplied without --trust-ring: every waiver will be rejected.`);
  }

  // Signed manual-review attestations: operator file only, never discovered in the target.
  let attestations = null;
  let attestationPolicy = null;
  if (args.attestationsPath) {
    if (!trustRing) return cliError('--attestations requires --trust-ring <operator approver trust ring>; manual attestations are never honored without one.');
    try {
      attestationPolicy = manualAttestation.loadManualAttestationPolicy();
      attestations = manualAttestation.loadManualAttestationsFile(args.attestationsPath, { targetDir });
    } catch (err) {
      return cliError(`Manual attestations rejected: ${err.message}`);
    }
    console.error(`[ATTEST] --attestations ${attestations.binding.path} sha256=${attestations.binding.sha256} (${attestations.binding.attestation_count} attestation(s))`);
    if (attestations.binding.inside_scanned_target) console.error(`[ATTEST WARNING] ${attestations.binding.path} lives inside the scanned target; only signatures from the operator trust ring are honored.`);
  }

  // Commit binding: must be the scanned HEAD when the directory is in a git repository.
  let commitCheck = null;
  if (args.commit) {
    commitCheck = verifyCommitAgainstHead(targetDir, args.commit);
    if (commitCheck.status === 'MISMATCH') {
      return cliError(`--commit ${commitCheck.expected} does not match HEAD ${commitCheck.head} of the scanned repository; refusing to bind evidence to a commit that was not scanned.`);
    }
    if (commitCheck.status === 'INVALID_COMMIT_FORMAT') {
      return cliError(`--commit "${commitCheck.expected}" must be a full 40- or 64-hex commit SHA when scanning a git repository.`);
    }
    if (commitCheck.status === 'GIT_ERROR') {
      return cliError(`Could not read HEAD of the scanned git repository to verify --commit: ${commitCheck.error}`);
    }
    if (commitCheck.status === 'NOT_A_GIT_REPOSITORY') {
      console.error(`[COMMIT] ${targetDir} is not a git repository: --commit ${args.commit} is recorded as UNVERIFIED` +
        (levelIndex(level) >= levelIndex(COMMIT_VERIFICATION_REQUIRED_FROM) ? ` and cannot pass at ${level}.` : '.'));
    }
  }

  // External reports: read and validated BEFORE the scan; any invalid report is a CLI error.
  let ingestion;
  try {
    ingestion = loadOperatorReports({
      lighthouse: args.lighthousePaths,
      crux: args.cruxPath,
      cruxOrigin: args.cruxOrigin,
      sarif: args.sarifPaths,
      siteUrl: args.siteUrl,
      maxAgeHours: args.reportMaxAgeHours,
      commit: args.commit,
      targetDir
    });
  } catch (err) {
    if (err instanceof IngestionError) return cliError(`Report ingestion rejected: ${err.message}`);
    throw err;
  }
  let liveOptions;
  try {
    liveOptions = prepareLiveOptions(args, process.env);
  } catch (err) {
    if (err instanceof LiveConfigError) return cliError(`Live probe rejected: ${err.message}`);
    throw err;
  }
  for (const b of ingestion.bindings) {
    console.error(`[INGEST] ${b.flag} ${b.path} sha256=${b.sha256}${b.stale ? ' (STALE)' : ''}`);
    if (b.inside_scanned_target) console.error(`[INGEST WARNING] ${b.path} lives inside the scanned target; make sure it was produced by this pipeline, not committed to the repository.`);
  }

  const projectName = args.project || config.project_name || path.basename(path.resolve(targetDir));
  const environment = args.env || config.default_environment || 'production';
  const outputDir = args.outputDir || config.output_directory || './.castle';

  // Coverage evidence
  const coveragePath = args.coveragePath || config.coverage_path || null;
  let coverageEvidence = null;
  if (coveragePath) {
    if (!isRegularFile(coveragePath)) return cliError(`Coverage file not found: ${coveragePath}`);
    try {
      const covAdapter = new gate.CoverageAdapter();
      coverageEvidence = covAdapter.parseLcovFile(coveragePath, {
        requireCoverage: args.requireCoverage || config.require_coverage,
        minLineCoverage: args.minCoverage !== null ? args.minCoverage : config.min_coverage,
        minBranchCoverage: args.minBranchCoverage !== null ? args.minBranchCoverage : config.min_branch_coverage
      });
    } catch (covErr) {
      return cliError(`Failed to parse coverage file: ${covErr.message}`);
    }
  } else if (args.requireCoverage || config.require_coverage) {
    const covAdapter = new gate.CoverageAdapter();
    coverageEvidence = covAdapter.parseLcovContent('', { requireCoverage: true });
  }

  const policyOverride = buildPolicyOverrideFromFlags(args, config);

  // Operator-only secrets allowlist (fingerprints); never discovered in the scanned target.
  let secretsAllowlist = null;
  if (args.secretsAllowlistPath) {
    try { secretsAllowlist = loadOperatorAllowlist(args.secretsAllowlistPath, { targetDir }); } catch (e) { return cliError(`Secrets allowlist rejected: ${e.message}`); }
    console.error(`[SECRETS] --secrets-allowlist ${secretsAllowlist.path} sha256=${secretsAllowlist.sha256} (${secretsAllowlist.entries.length} fingerprint(s), ${secretsAllowlist.expired} expired)`);
  }
  if (args.licensePolicyPath) {
    try { require('../analyzers/license-compliance-probe').loadLicensePolicy(args.licensePolicyPath, targetDir); } catch (e) { return cliError(e.message); }
  }

  // Execute Castle Native Probes
  const scanResult = gate.runNativeScan(targetDir, {
    ignoredDirs: config.ignored_directories,
    maxFileSizeBytes: config.max_file_size_bytes,
    requiredRoutes: config.required_routes,
    gateLevel: level,
    secretsAllowlist,
    secretsMaxCommits: args.secretsMaxCommits || undefined,
    secretsMinHistoryDepth: args.secretsMinHistoryDepth || undefined,
    licensePolicyPath: args.licensePolicyPath || undefined
  });
  if (!scanResult || typeof scanResult !== 'object') throw new Error('Native scan returned no result.');
  if (!scanResult.gate_evidence || typeof scanResult.gate_evidence !== 'object') scanResult.gate_evidence = {};
  if (!scanResult.detailed_findings || typeof scanResult.detailed_findings !== 'object') scanResult.detailed_findings = {};
  let scanIntegrity = scanResult.gate_evidence.scan_integrity;
  if (!scanIntegrity || typeof scanIntegrity !== 'object') {
    scanIntegrity = { schema: 'castle-gate/scan-integrity/v1', complete: false, incomplete_reasons: ['SCAN_INTEGRITY_EVIDENCE_MISSING'] };
    scanResult.gate_evidence.scan_integrity = scanIntegrity;
  }

  const qualityEvidence = {
    coverage: coverageEvidence,
    duplication: scanResult.gate_evidence.duplication_metrics ? {
      analysis_complete: scanResult.gate_evidence.duplication_metrics.analysis_complete,
      limit_reached: scanResult.gate_evidence.duplication_metrics.limit_reached,
      gate_evidence: { duplication_metrics: scanResult.gate_evidence.duplication_metrics }
    } : null,
    ast: {
      gate_evidence: {
        complexity_metrics: scanResult.gate_evidence.complexity_metrics,
        quality_metrics: scanResult.gate_evidence.quality_metrics
      },
      findings: scanResult.detailed_findings['AstProbe'] || []
    }
  };

  if (coverageEvidence && Array.isArray(coverageEvidence.findings) && coverageEvidence.findings.length > 0) {
    scanResult.detailed_findings['CoverageAdapter'] = coverageEvidence.findings;
  }

  // Supply chain: KEV, EPSS, dependency audit. Errors are recorded, never swallowed.
  const scCache = new gate.SupplyChainCache({ offline: args.offline, intelDir: args.intelDir });
  const kevAdapter = new gate.CisaKevAdapter({ offline: args.offline, intelDir: args.intelDir });
  const epssAdapter = new gate.EpssAdapter({ offline: args.offline, intelDir: args.intelDir });
  const kevState = await initializeKev(kevAdapter, args.offline);

  const dependency = await runDependencyAudit(targetDir, { offline: args.offline, kevAdapter, epssAdapter });
  if (dependency.findings.length > 0) scanResult.detailed_findings['OsvAdapter'] = dependency.findings;
  if (dependency.audit.status === 'INCONCLUSIVE') {
    console.error(`[SUPPLY CHAIN] Dependency audit INCONCLUSIVE: ${dependency.audit.reason}`);
  }
  const supplyChainVulns = dependency.vulnerabilities;

  // Container Probe
  let containerEvidence = null;
  const containerAdapter = new gate.ContainerAdapter();
  const dockerfilePath = path.join(targetDir, 'Dockerfile');
  const dockerfileContent = isRegularFile(dockerfilePath) ? fs.readFileSync(dockerfilePath, 'utf8') : null;
  if (args.imageRef || dockerfileContent) {
    containerEvidence = containerAdapter.parse({
      imageRef: args.imageRef,
      dockerfile: dockerfileContent,
      dockerfilePath: dockerfilePath
    });
    if (containerEvidence.findings.length > 0) {
      scanResult.detailed_findings['ContainerAdapter'] = containerEvidence.findings;
    }
  }

  // IaC Probe
  const iacAdapter = new gate.IacAdapter();
  const iacTarget = args.iacDir || targetDir;
  const iacEvidence = iacAdapter.parse(iacTarget);
  if (iacEvidence.findings.length > 0) {
    scanResult.detailed_findings['IacAdapter'] = iacEvidence.findings;
  }

  // Live-site observation (only with --live); merged before ingestion so placeholders cannot mask it.
  let live = null;
  if (liveOptions) {
    live = await runLiveSiteProbe(liveOptions);
    applyLiveEvidence(scanResult, live);
    console.error(`[LIVE] ${live.site_host} observed at ${live.observed_at} sha256=${live.sha256} (${live.observation.limits.requests_used} requests): ` +
      Object.entries(live.controls).map(([id, c]) => `${id}=${c.status}`).join(' '));
  }

  // Map ingested reports and the dependency audit to CQS controls (bound into gate_evidence).
  applyIngestedEvidence(scanResult, ingestion, { gateLevel: level, dependencyAudit: dependency.audit, targetDir });
  if (live) scanResult.gate_evidence.ingested_reports.push(liveBinding(live));

  // Manual attestations merge AFTER every automated source so a sensor FAIL always stands.
  if (attestations) {
    const renderedDir = process.env.CASTLE_RENDERED_DIR;
    const summary = manualAttestation.applyManualAttestations(scanResult, attestations, {
      trustRing,
      policy: attestationPolicy,
      projectName,
      commitSha: args.commit,
      siteUrl: args.siteUrl,
      renderedDir: renderedDir && path.isAbsolute(renderedDir) ? renderedDir : null
    });
    for (const h of summary.honored) {
      console.error(`[ATTEST] ${h.attestation_id} ${h.control_id} ${h.result} by ${h.reviewer_key_id} (${h.reviewer.role})${h.applied ? '' : ` NOT APPLIED (${h.reason})`}`);
    }
    for (const r of summary.rejected) console.error(`[ATTEST REJECTED] ${r.attestation_id || '(no id)'} ${r.control_id || '(no control)'}: ${r.reason}`);
    for (const c of summary.conflicts) console.error(`[ATTEST CONFLICT] ${c.control_id}: ${c.kind}`);
  }

  const supplyChainEvidence = {
    dependency_audit: dependency.audit,
    vulnerabilities: supplyChainVulns,
    cisa_kev: {
      catalog_available: kevState.catalog_available,
      kev_active_count: supplyChainVulns.filter(v => v.cisa_kev && v.cisa_kev.in_kev).length,
      error: kevState.error
    },
    container: containerEvidence,
    iac: iacEvidence,
    intelligence_sources: {
      freshness_status: scCache.checkFreshness(new Date().toISOString(), 24),
      offline_mode: args.offline
    }
  };

  // Provenance & Build Analysis: an error is recorded and forces a non-pass.
  let provenanceEvidence = null;
  let slsaLevel = 0;
  try {
    provenanceEvidence = gate.buildProvenance(targetDir, {
      gitOverrides: args.commit ? { commit_sha: args.commit } : {}
    });
    slsaLevel = gate.assessSlsaLevel(provenanceEvidence);
  } catch (e) {
    const message = ((e && e.message) || String(e)).slice(0, 500);
    console.error(`[PROVENANCE] Build provenance failed: ${message}`);
    provenanceEvidence = null;
    scanIntegrity.provenance_error = message;
    addIntegrityProblem(scanIntegrity, 'PROVENANCE_ERROR');
  }

  // Commit verification result is part of the (signed) evidence.
  if (commitCheck) {
    scanIntegrity.commit_verification = {
      status: commitCheck.status,
      verified: commitCheck.status === 'MATCH',
      expected: commitCheck.expected,
      head: commitCheck.head || null
    };
    if (commitCheck.status !== 'MATCH' && levelIndex(level) >= levelIndex(COMMIT_VERIFICATION_REQUIRED_FROM)) {
      addIntegrityProblem(scanIntegrity, 'COMMIT_UNVERIFIED');
    }
  }

  const targetSystem = { name: projectName, environment, source_dir: targetDir };
  const execution = gate.executeCastleGate({
    target_system: targetSystem,
    gate_level: level,
    raw_evidence: scanResult.raw_evidence,
    gate_evidence: scanResult.gate_evidence,
    quality_evidence: qualityEvidence,
    supply_chain_evidence: supplyChainEvidence,
    provenance_evidence: provenanceEvidence,
    policy_override: policyOverride,
    detailed_findings: scanResult.detailed_findings,
    scanner_metadata: scanResult.scanner_metadata,
    commit_sha: args.commit,
    output_dir: outputDir,
    waivers: waivers,
    trust_ring: trustRing,
    private_key_pem: privateKeyPem,
    public_key_pem: publicKeyPem
  });

  const gateState = execution.gate_decision.gate_state;
  const exitCode = exitCodeForState(gateState);

  let attestationBundle = null;
  let transparencyReceipt = null;
  if (args.attest) {
    const subjectSha = provenanceEvidence && provenanceEvidence.subject && provenanceEvidence.subject.digest && provenanceEvidence.subject.digest.sha256;
    attestationBundle = gate.createAttestationBundle({
      subjectName: projectName,
      subjectDigestSha256: subjectSha || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      sourceDir: targetDir,
      commitSha: args.commit,
      cqsResult: execution.cqs_result,
      gateDecision: execution.gate_decision,
      cycloneDxSbom: execution.sbom,
      supplyChainEvidence: supplyChainEvidence,
      privateKeyPem: privateKeyPem,
      keyId: gate.deriveKeyId(publicKeyPem)
    });

    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
    fs.writeFileSync(path.join(outputDir, 'attestations.json'), JSON.stringify(attestationBundle, null, 2), 'utf8');

    if (args.rekor) {
      try {
        const envelopeToLog = attestationBundle.envelopes ? (attestationBundle.envelopes.build_provenance || attestationBundle.envelopes.verdict) : null;
        if (envelopeToLog) {
          transparencyReceipt = await gate.publishToRekor(envelopeToLog, {
            offline: args.offline,
            publicKeyPem: publicKeyPem
          });
          if (transparencyReceipt) {
            fs.writeFileSync(path.join(outputDir, 'transparency-receipt.json'), JSON.stringify(transparencyReceipt, null, 2), 'utf8');
          }
        }
      } catch (rekorErr) {
        console.error(`[CLI WARNING] Transparency log record notice: ${rekorErr.message}`);
      }
    }
  }

  // Signed reevaluation package (input for `castle-gate reevaluate --key <public.pem>`).
  let reevaluationPackagePath = null;
  if (privateKeyPem) {
    const pkg = buildReevaluationPackage({
      execution,
      targetSystem,
      level,
      commitSha: (execution.release_certificate && execution.release_certificate.target_system && execution.release_certificate.target_system.commit_sha) || args.commit || null,
      gateEvidence: scanResult.gate_evidence,
      qualityEvidence,
      supplyChainEvidence,
      provenanceEvidence,
      privateKeyPem
    });
    if (!fs.existsSync(outputDir)) fs.mkdirSync(outputDir, { recursive: true });
    reevaluationPackagePath = path.join(outputDir, REEVALUATION_PACKAGE_FILE);
    fs.writeFileSync(reevaluationPackagePath, JSON.stringify(pkg, null, 2), 'utf8');
  }

  if (args.jsonOutput) {
    console.log(JSON.stringify(execution, null, 2));
  } else {
    console.log('\n================================================================');
    console.log(`CASTLE SECURITY & QUALITY GATE EVALUATION: [${level}]`);
    console.log('================================================================');
    console.log(`Target System:      ${projectName} (${environment})`);
    console.log(`CQS Score:          ${execution.cqs_result.summary.cqs_display_score} / 100.0`);
    console.log(`CQS Verdict:        ${execution.cqs_result.summary.final_verdict}`);
    console.log(`Gate Breakers:      ${execution.gate_decision.cqs_summary.gate_breakers_status || (execution.cqs_result.gate_breakers && execution.cqs_result.gate_breakers.status) || 'CLEARED'}`);
    console.log(`Gate Decision:      ${gateState}`);
    console.log(`Exit Code:          ${exitCode}`);

    if (execution.gate_decision.quality_summary) {
      const qs = execution.gate_decision.quality_summary;
      console.log('----------------------------------------------------------------');
      console.log('Quality Engineering Metrics:');
      console.log(`  Line Coverage:      ${qs.line_coverage_pct !== null ? qs.line_coverage_pct + '%' : 'N/A'}`);
      console.log(`  Branch Coverage:    ${qs.branch_coverage_pct !== null ? qs.branch_coverage_pct + '%' : 'N/A'}`);
      console.log(`  Code Duplication:   ${qs.duplication_pct !== null ? qs.duplication_pct + '%' : 'N/A'}`);
      console.log(`  Max Complexity:     ${qs.max_complexity !== null ? qs.max_complexity : 'N/A'}`);
      console.log(`  Quality Smells:     ${qs.quality_smells_count}`);
      console.log(`  Policy Violations:  ${qs.violations_count}`);
    }

    const sc = execution.gate_decision.supply_chain_summary;
    console.log('----------------------------------------------------------------');
    console.log('Supply Chain Security Metrics:');
    console.log(`  Dependency Audit:      ${dependency.audit.status}${dependency.audit.reason ? ` (${dependency.audit.reason})` : ''}`);
    console.log(`  CISA KEV Catalog:      ${kevState.catalog_available ? 'AVAILABLE' : 'UNAVAILABLE'}`);
    if (sc) {
      console.log(`  Total Vulnerabilities: ${sc.total_vulnerabilities}`);
      console.log(`  P1 Immediate CVEs:     ${sc.p1_immediate_count}`);
      console.log(`  P2 High CVEs:          ${sc.p2_high_count}`);
      console.log(`  CISA KEV Active CVEs:  ${sc.cisa_kev_active_count}`);
      console.log(`  Max Risk Score (RPS):  ${sc.max_risk_priority_score}`);
      console.log(`  Critical IaC Issues:   ${sc.iac_critical_count}`);
      console.log(`  High IaC Issues:       ${sc.iac_high_count}`);
      console.log(`  Intel Freshness:       ${sc.intelligence_freshness}`);
      console.log(`  Policy Violations:     ${sc.violations_count}`);
    }

    if (execution.gate_decision.provenance_summary || args.attest || args.hermetic || args.requireProvenance) {
      const ps = execution.gate_decision.provenance_summary;
      const slsaDisp = ps ? (ps.slsa_readiness_level !== undefined ? ps.slsa_readiness_level : (ps.slsa_level !== undefined ? ps.slsa_level : slsaLevel)) : slsaLevel;
      console.log('----------------------------------------------------------------');
      console.log('Provenance & Attestation Metrics:');
      console.log(`  SLSA Level:         ${slsaDisp}`);
      console.log(`  Hermetic Build:     ${provenanceEvidence && provenanceEvidence.hermetic ? 'YES' : 'NO'}`);
      console.log(`  Attestation Bundle: ${attestationBundle ? 'GENERATED' : 'N/A'}`);
      console.log(`  Transparency Log:   ${transparencyReceipt ? `${transparencyReceipt.mode} (#${transparencyReceipt.log_index})` : 'N/A'}`);
      console.log(`  Policy Violations:  ${ps ? ps.violations_count : 0}`);
    }

    if (execution.gate_decision.blockers.length > 0) {
      console.log('\nBLOCKERS / DEFICIENCIES:');
      execution.gate_decision.blockers.forEach((b, idx) => {
        console.log(`  ${idx + 1}. [${b.code || b.type}] ${b.message || b.details || 'Blocked'}`);
      });
    }

    if (execution.release_certificate) {
      console.log(`\nRELEASE AUTHORIZED: Certificate ID ${execution.release_certificate.certificate_id}`);
    }
    console.log('================================================================\n');
  }
  printEvidenceCompleteness(execution.gate_decision, { dependencyAudit: dependency.audit });

  if (hooks && typeof hooks.onScanComplete === 'function') {
    hooks.onScanComplete({
      execution,
      gate_state: gateState,
      exit_code: exitCode,
      output_dir: outputDir,
      certificate_path: execution.release_certificate ? path.join(outputDir, 'release-certificate.json') : null,
      reevaluation_package_path: reevaluationPackagePath
    });
  }

  return exitCode;
}

/**
 * `castle-gate attest`: signs one manual-review attestation with the reviewer's Ed25519 key.
 * Strict: every required flag must be present, flags that make no sense here are errors.
 */
function cmdAttest(args) {
  const missing = [];
  if (!args.attestControl) missing.push('--control');
  if (!args.attestResult) missing.push('--result');
  if (!args.attestMethod) missing.push('--method');
  if (!args.project) missing.push('--project');
  if (!args.keyPath) missing.push('--key');
  if (args.attestExpiresDays === null) missing.push('--expires-days');
  if (!args.outPath) missing.push('--output');
  if (missing.length) return cliError(`attest requires ${missing.join(', ')}.`);
  if (args.commit && (args.siteUrl || args.scanDir || args.attestContentDigest)) {
    return cliError('attest scope is either --commit or --site-url with --dir/--content-digest, not both.');
  }
  if (!args.commit && !args.siteUrl) return cliError('attest requires a scope: --commit <40-hex sha> or --site-url <https url>.');
  if (args.siteUrl && !!args.scanDir === !!args.attestContentDigest) {
    return cliError('a site-scoped attestation needs exactly one of --dir <built site> or --content-digest sha256:<hex>.');
  }
  const unrelated = [['--level', args.level], ['--trust-ring', args.trustRingPath], ['--waivers', args.waiversPath], ['--config', args.configPath],
    ['--sign', args.sign], ['--output-dir', args.outputDir], ['--env', args.env], ['--pubkey', args.pubkeyPath]];
  for (const [flag, used] of unrelated) if (used) return cliError(`${flag} is not valid for "attest".`);
  const result = args.attestResult.trim().toUpperCase();
  if (!['PASS', 'FAIL', 'N/A'].includes(result)) return cliError(`--result must be PASS, FAIL or N/A (got "${args.attestResult}").`);

  if (!isRegularFile(args.keyPath)) return cliError(`Reviewer key not found: ${args.keyPath}`);
  let key;
  try { key = loadKey(args.keyPath); } catch (e) { return cliError(`Failed to load reviewer key: ${e.message}`); }
  if (key.type !== 'private') return cliError('attest --key must be the reviewer\'s Ed25519 PRIVATE key.');

  let contentDigest = args.attestContentDigest || undefined;
  if (args.siteUrl && args.scanDir) {
    try { contentDigest = manualAttestation.computeSiteContentDigest(path.resolve(args.scanDir)); } catch (e) { return cliError(`Cannot digest --dir ${args.scanDir}: ${e.message}`); }
  }

  let existing = [];
  const outPath = path.resolve(args.outPath);
  if (fs.existsSync(outPath)) {
    let st;
    try { st = fs.lstatSync(outPath); } catch (e) { return cliError(`Cannot stat --output ${args.outPath}: ${e.message}`); }
    if (!st.isFile()) return cliError(`--output ${args.outPath} is not a regular file.`);
    try { existing = JSON.parse(fs.readFileSync(outPath, 'utf8')); } catch (e) { return cliError(`--output ${args.outPath} exists but is not valid JSON: ${e.message}`); }
    if (!Array.isArray(existing)) return cliError(`--output ${args.outPath} exists but is not a JSON array of attestations.`);
  }

  let attestation;
  try {
    attestation = manualAttestation.createManualAttestation({
      controlId: args.attestControl.trim(),
      result,
      method: args.attestMethod,
      naReason: args.attestNaReason === null ? undefined : args.attestNaReason,
      project: args.project,
      commit: args.commit || undefined,
      siteUrl: args.siteUrl || undefined,
      contentDigest,
      expiresDays: args.attestExpiresDays,
      privateKeyPem: key.privateKeyPem
    });
  } catch (e) {
    return cliError(`attest: ${e.message}`);
  }

  const dir = path.dirname(outPath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${outPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(existing.concat([attestation]), null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });
  fs.renameSync(tmpPath, outPath);
  console.error(`[ATTEST] Signed ${attestation.attestation_id} (${attestation.control_id} ${attestation.result}) with ${attestation.reviewer.key_id}; expires ${attestation.expires_at}.`);
  console.error(`[ATTEST] Written to ${outPath} (${existing.length + 1} attestation(s)). The key must be registered in the operator trust ring with a role that covers ${attestation.control_id}.`);
  if (args.jsonOutput) process.stdout.write(JSON.stringify(attestation) + '\n');
  return EXIT_PASSED;
}

function cmdEvaluate(args) {
  const evidenceFile = args.evidencePath || args.artifactPath;
  if (!evidenceFile || !isRegularFile(evidenceFile)) return cliError('Missing or invalid evidence file path (--evidence <path>).');
  if (!args.level) return cliError('evaluate requires an explicit --level (C1..C6).');

  let evidenceData;
  try {
    evidenceData = JSON.parse(fs.readFileSync(evidenceFile, 'utf8'));
  } catch (e) {
    return cliError(`Failed to parse evidence file JSON: ${e.message}`);
  }
  if (!evidenceData || typeof evidenceData !== 'object' || Array.isArray(evidenceData)) {
    return cliError('Evidence file must contain a JSON object.');
  }

  let filePolicy = null;
  if (args.policyPath) {
    const ext = path.extname(args.policyPath).toLowerCase();
    if (['.js', '.cjs', '.mjs', '.ts', '.cts', '.mts'].includes(ext)) {
      return cliError('--policy must be a JSON file; executable policies are never loaded.');
    }
    if (!isRegularFile(args.policyPath)) return cliError(`Policy file not found: ${args.policyPath}`);
    try {
      filePolicy = JSON.parse(fs.readFileSync(args.policyPath, 'utf8'));
    } catch (e) {
      return cliError(`Failed to parse policy file JSON: ${e.message}`);
    }
    if (!filePolicy || typeof filePolicy !== 'object' || Array.isArray(filePolicy)) {
      return cliError('--policy must contain a JSON object.');
    }
  }
  // Both are applied tighten-only on top of the ratified matrix by the engine.
  const policyOverride = mergeOverrides(filePolicy, buildPolicyOverrideFromFlags(args));

  const pickCommit = (v) => (typeof v === 'string' && v && v !== 'unspecified_sha' && v !== 'UNSPECIFIED_COMMIT') ? v : null;
  const commitSha = pickCommit(args.commit)
    || pickCommit(evidenceData.commit_sha)
    || pickCommit(evidenceData.target_system && evidenceData.target_system.commit_sha)
    || pickCommit(evidenceData.provenance && evidenceData.provenance.commit_sha);

  const level = args.level;
  const execution = gate.executeCastleGate({
    target_system: evidenceData.target_system || { name: args.project || 'target-system', environment: args.env || 'evaluation' },
    gate_level: level,
    raw_evidence: evidenceData.raw_evidence || (evidenceData.evidence && evidenceData.evidence.controls) || {},
    gate_evidence: evidenceData.gate_evidence || {},
    quality_evidence: evidenceData.quality_evidence || null,
    supply_chain_evidence: evidenceData.supply_chain_evidence || null,
    provenance_evidence: evidenceData.provenance_evidence || null,
    attestations: evidenceData.attestations || [],
    policy_override: policyOverride,
    commit_sha: commitSha,
    output_dir: args.outputDir
  });
  const exitCode = exitCodeForState(execution.gate_decision.gate_state);
  if (args.jsonOutput) {
    console.log(JSON.stringify(execution, null, 2));
  } else {
    console.log(`Castle Gate Evaluation: [${level}] -> ${execution.gate_decision.gate_state} (Exit code: ${exitCode})`);
  }
  printEvidenceCompleteness(execution.gate_decision);
  return exitCode;
}

// ---------------------------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------------------------

/**
 * Runs the CLI. Always resolves to an exit code 0..3.
 * @param {string[]} rawArgs
 * @param {{onScanComplete?: Function}} [hooks] Programmatic hooks (used by the GitHub Action entry)
 */
async function runCli(rawArgs, hooks = {}) {
  // `monitor` has its own strict parser (castle-gate/cli/monitor-cmd.js).
  if (Array.isArray(rawArgs) && rawArgs[0] === 'monitor') return require('./monitor-cmd').runMonitorCli(rawArgs.slice(1).map(String));
  if (Array.isArray(rawArgs) && rawArgs[0] === 'seal') return require('./seal-cmd').runSeal(rawArgs.slice(1).map(String), hooks);
  if (Array.isArray(rawArgs) && rawArgs[0] === 'report') return require('./report-cmd').runReport(rawArgs.slice(1).map(String), hooks);
  if (Array.isArray(rawArgs) && rawArgs[0] === 'shield') return require('./shield-cmd').runShield(rawArgs.slice(1).map(String));
  if (Array.isArray(rawArgs) && rawArgs[0] === 'hunter') return require('./hunter-cmd').runHunterCli(rawArgs.slice(1).map(String));
  if (Array.isArray(rawArgs) && rawArgs[0] === 'panel') return require('./panel-cmd').runPanel(rawArgs.slice(1).map(String), hooks);
  const args = parseArgs(rawArgs);

  if (args.errors.length > 0) {
    for (const e of args.errors) console.error(`[CLI ERROR] ${e}`);
    console.error('Run "castle-gate help" for usage.');
    return EXIT_CLI_ERROR;
  }

  if (!args.command) {
    printUsage(process.stderr);
    console.error('[CLI ERROR] No command given.');
    return EXIT_CLI_ERROR;
  }

  if (args.command !== 'scan' && args.command !== 'help' && args.command !== 'version') {
    const scanOnly = [['--lighthouse', args.lighthousePaths.length > 0], ['--crux', args.cruxPath], ['--crux-origin', args.cruxOrigin], ['--site-url', args.siteUrl && args.command !== 'attest'],
      ['--report-max-age-hours', args.reportMaxAgeHours !== null], ['--attestations', args.attestationsPath],
      ['--live', args.live], ['--live-path', args.livePaths.length > 0], ['--live-ca', args.liveCaPath],
      ['--live-bypass-header', args.liveBypassHeader], ['--secrets-allowlist', args.secretsAllowlistPath], ['--secrets-max-commits', args.secretsMaxCommits !== null],
      ['--secrets-min-history-depth', args.secretsMinHistoryDepth !== null]];
    for (const [flag, used] of scanOnly) {
      if (used) return cliError(`${flag} is only valid for "scan".`);
    }
    if (args.sarifPaths.length > 0 && args.command !== 'verify' && args.command !== 'verify-cert') {
      return cliError('--sarif is only valid for "scan" (ingestion) and "verify" (bound SARIF report).');
    }
  }

  if (args.command !== 'attest' && args.command !== 'help' && args.command !== 'version') {
    const attestOnly = [['--control', args.attestControl], ['--result', args.attestResult], ['--method', args.attestMethod],
      ['--na-reason', args.attestNaReason], ['--content-digest', args.attestContentDigest], ['--expires-days', args.attestExpiresDays !== null]];
    for (const [flag, used] of attestOnly) {
      if (used) return cliError(`${flag} is only valid for "attest".`);
    }
  }

  switch (args.command) {
    case 'help':
      printUsage(process.stdout);
      return EXIT_PASSED;
    case 'version':
      return cmdVersion(args);
    case 'keygen':
      return cmdKeygen(args);
    case 'key-backup':
    case 'backup-key':
      return cmdKeyBackup(args);
    case 'key-restore':
    case 'restore-key':
      return cmdKeyRestore(args);
    case 'verify-cert':
    case 'verify':
      return cmdVerify(args);
    case 'reevaluate':
      return cmdReevaluate(args);
    case 'verify-runtime':
    case 'runtime-verify':
      return cmdVerifyRuntime(args);
    case 'scan':
      return cmdScan(args, hooks);
    case 'evaluate':
      return cmdEvaluate(args);
    case 'attest':
      return cmdAttest(args);
    case 'self-check':
      return require('./self-check-command').cmdSelfCheck(args);
    default:
      printUsage(process.stderr);
      return cliError(`Unknown command: "${args.command}".`);
  }
}

let fatalHandlersInstalled = false;
/** Any uncaught exception or unhandled rejection terminates with exit 3 (never 0). */
function installFatalHandlers(label = 'CASTLE GATE') {
  if (fatalHandlersInstalled) return;
  fatalHandlersInstalled = true;
  const die = (kind) => (err) => {
    try {
      process.stderr.write(`[${label} FATAL] ${kind}: ${(err && (err.stack || err.message)) || String(err)}\n`);
    } catch (e) { /* ignore */ }
    process.exit(EXIT_CLI_ERROR);
  };
  process.on('uncaughtException', die('uncaught exception'));
  process.on('unhandledRejection', die('unhandled rejection'));
}

/**
 * Exits only after stdout/stderr are flushed: process.exit() on a pipe drops whatever is still
 * queued, which truncated large --json output (> 64 KiB) for CI consumers.
 */
function exitAfterFlush(code) {
  process.exitCode = code;
  let pending = 2;
  const done = () => { if (--pending === 0) process.exit(code); };
  setTimeout(() => process.exit(code), 30000).unref();
  try { process.stdout.write('', done); } catch (e) { done(); }
  try { process.stderr.write('', done); } catch (e) { done(); }
}

/** Process entry point: runs the CLI and exits with a normalized code (crashes => 3). */
function main(argv, label = 'CASTLE GATE') {
  installFatalHandlers(label);
  let result;
  try {
    result = runCli(argv);
  } catch (err) {
    console.error(`[${label} FATAL] ${(err && (err.stack || err.message)) || err}`);
    process.exit(EXIT_CLI_ERROR);
    return;
  }
  Promise.resolve(result).then(
    code => exitAfterFlush(normalizeExitCode(code)),
    err => {
      console.error(`[${label} FATAL] ${(err && (err.stack || err.message)) || err}`);
      process.exit(EXIT_CLI_ERROR);
    }
  );
}

if (require.main === module) {
  main(process.argv.slice(2), 'CLI');
}

module.exports = {
  runCli,
  parseArgs,
  main,
  installFatalHandlers,
  normalizeExitCode,
  exitCodeForState,
  runDependencyAudit,
  REEVALUATION_PACKAGE_SCHEMA,
  REEVALUATION_PACKAGE_FILE
};
