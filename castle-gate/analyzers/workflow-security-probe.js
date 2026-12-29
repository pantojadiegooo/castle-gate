/**
 * Castle Security & Quality Gate — CI Workflow Security Native Probe
 *
 * Static analysis of the scanned repository's GitHub Actions configuration
 * (`.github/workflows/*.yml|yaml`, a root `action.yml` and `.github/actions/**\/action.yml`).
 * Castle Gate's own implementation, written from scratch; the rule set is informed by the
 * public documentation of zizmor (MIT), actionlint (MIT), OpenSSF Scorecard
 * "Dangerous-Workflow" / "Token-Permissions" / "Pinned-Dependencies" (Apache-2.0), poutine
 * (Apache-2.0), the GitHub docs on pull_request_target and the OWASP GitHub Actions Cheat Sheet.
 * No code or rule text was copied (see THIRD_PARTY_NOTICES.md).
 *
 * Rules (severity CRITICAL > HIGH > MEDIUM > LOW > INFO):
 *   untrusted-checkout          pull_request_target / workflow_run / issue_comment checking out PR head code
 *   template-injection          `${{ attacker-controlled }}` expanded inside `run:` / github-script
 *   unpinned-uses               action or reusable workflow not pinned to a full commit SHA
 *   unpinned-image              container / service / docker:// image without a digest
 *   excessive-permissions       missing top-level `permissions:`, `write-all`, top-level write scopes
 *   secrets-inherit             `secrets: inherit` to a reusable workflow
 *   self-hosted-runner          self-hosted runner reachable from pull-request style triggers
 *   artipacked                  checkout without `persist-credentials: false` (+ .git/workspace upload)
 *   curl-pipe-shell             remote script piped into an interpreter
 *   insecure-commands           ACTIONS_ALLOW_UNSECURE_COMMANDS / ::set-env / ::add-path
 *   artifact-poisoning          workflow_run downloading artifacts of the triggering run and executing
 *   github-env-injection        writes to GITHUB_ENV / GITHUB_PATH in privileged triggers
 *   hardcoded-container-credentials  literal registry password in container/services credentials
 *   overprovisioned-secrets     toJSON(secrets) / dynamic secrets[...] access
 *   spoofable-bot-condition     `github.actor == '...[bot]'` used as an authorization check
 *   dangerous-trigger           pull_request_target / workflow_run present (review signal)
 *   adhoc-install               `npm install`, unversioned `npx`/`pip install` in CI (Pinned-Dependencies)
 *   gate-bypass                 a security gate step neutralised (continue-on-error, `|| true`, `if: false`)
 *   unparseable-workflow        a workflow file that the safe parser could not read (fail closed)
 *
 * CQS mapping (documented in docs/GATE-RESEARCH.md):
 *   - CRITICAL findings (untrusted checkout followed by execution, template injection of an
 *     attacker-controlled context) set gate breaker GB-03 "Critical Injection Vulnerability".
 *   - HIGH pinning findings (unpinned third-party uses, curl|sh) => MNT-02.1 FAIL (CI dependencies
 *     are part of the dependency tree; a mutable ref is an unlocked dependency).
 *   - HIGH credential-exposure findings (artipacked upload, external secrets: inherit, hardcoded
 *     container credentials, toJSON(secrets)) => SEC-05.1 FAIL.
 *   The probe only ever emits FAIL for those controls (never PASS): absence of a workflow
 *   finding does not prove a control. Everything else is recorded in
 *   gate_evidence.ci_workflow_security and detailed findings.
 *
 * Safety: files are read (never executed) through BaseAnalyzer.safeReadFile, symlinks must stay
 * inside the workspace, and YAML is parsed by the dependency-free yaml-lite subset parser.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { BaseAnalyzer } = require('./base-analyzer');
const { validatePathWithinWorkspace } = require('./security-guard');
const { parseYaml, lineOf, isMap } = require('./yaml-lite');

const PROBE_NAME = 'CastleWorkflowSecurityProbe';
const SEVERITY_ORDER = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const MAX_WORKFLOW_FILES = 200;
const MAX_WORKFLOW_BYTES = 1024 * 1024;

/** Triggers that run with secrets / a write token in the base repository's context. */
const PRIVILEGED_TRIGGERS = new Set(['pull_request_target', 'workflow_run', 'issue_comment']);
/** Triggers whose payload an outside contributor can influence. */
const EXTERNAL_TRIGGERS = new Set(['pull_request', 'pull_request_target', 'pull_request_review', 'pull_request_review_comment',
  'issue_comment', 'issues', 'discussion', 'discussion_comment', 'workflow_run', 'push', 'fork', 'watch', 'workflow_call',
  'merge_group', 'gollum', 'release', 'create', 'delete', 'check_run', 'check_suite', 'status', 'label', 'milestone', 'project',
  'project_card', 'project_column', 'public', 'registry_package', 'page_build', 'deployment', 'deployment_status', 'branch_protection_rule']);
/** Triggers on which a PR author's code may reach a runner. */
const PR_CODE_TRIGGERS = new Set(['pull_request', 'pull_request_target', 'issue_comment', 'workflow_run', 'pull_request_review', 'pull_request_review_comment']);

/** First-party owners that may be ref-pinned by default (same default as zizmor's policy). */
const DEFAULT_REF_PIN_OWNERS = ['actions', 'github'];

/**
 * Attacker-controllable expression contexts (normalised to dotted form, `*` for indexes).
 * Sources: GitHub Security Lab "untrusted input" list, actionlint's untrusted-inputs table.
 */
const UNTRUSTED_CONTEXT_PATTERNS = [
  /^github\.event\.(issue|discussion)\.(title|body)$/,
  /^github\.event\.pull_request\.(title|body|head\.ref|head\.label|head\.repo\.default_branch|head\.repo\.description|head\.repo\.homepage)$/,
  /^github\.event\.(comment|review|review_comment)\.body$/,
  /^github\.event\.pages\.[^.]+\.page_name$/,
  /^github\.event\.commits\.[^.]+\.(message|author\.(name|email)|committer\.(name|email))$/,
  /^github\.event\.head_commit\.(message|author\.(name|email)|committer\.(name|email))$/,
  /^github\.head_ref$/,
  /^github\.event\.workflow_run\.(head_branch|display_title|head_commit\.(message|author\.(name|email)|committer\.(name|email))|pull_requests\.[^.]+\.head\.ref|head_repository\.description)$/,
  /^github\.event\.\*\.(body|title|message|head_branch|ref)$/,
  /^github\.event\.[a-z_]+\.\*\.(body|title|message)$/
];
/** Whole objects dumped into code (contain the fields above). */
const UNTRUSTED_OBJECT_PATTERNS = [
  /^github\.event$/, /^github\.event\.(pull_request|issue|comment|review|review_comment|discussion|head_commit|commits|workflow_run)$/
];
/** Writer- or caller-controlled contexts: injection is possible but needs privileges. */
const SEMI_TRUSTED_PATTERNS = [/^inputs\./, /^github\.event\.inputs\./, /^github\.event\.client_payload\./];

/** Checkout refs / repositories that point at untrusted PR code. */
const UNTRUSTED_REF_RE = /github\.event\.pull_request\.head\.(sha|ref)|github\.event\.pull_request\.merge_commit_sha|github\.head_ref|refs\/pull\/|github\.event\.workflow_run\.(head_sha|head_branch|head_commit|pull_requests)|github\.event\.pull_request\.head\.repo\.(full_name|clone_url|ssh_url|git_url)|github\.event\.workflow_run\.head_repository|github\.event\.issue\.pull_request|github\.event\.comment/;
const RUN_CHECKOUT_RE = /\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull\/|\bgit\s+(checkout|switch|reset|clone|pull)\b[^\n]*\$\{\{\s*github\.(event\.pull_request\.head|head_ref|event\.workflow_run\.head)/;

const CURL_PIPE_RES = [
  /\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+\S+\s+)*(ba|z|da|k|fi)?sh\b/,
  /\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(python[0-9.]*|node|perl|ruby|php)\b/,
  /\b(ba|z)?sh\s+(-\S+\s+)*<\(\s*(curl|wget)\b/,
  /\b(ba|z)?sh\s+-c\s+["']?\$\(\s*(curl|wget)\b/,
  /\b(iex|invoke-expression)\b[^\n]*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b/i,
  /\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(iex|invoke-expression)\b/i
];

/** Security gates whose result must not be neutralised (gate-bypass rule). */
const GATE_TOOL_RE = /\b(castle-gate|castle-verify|zizmor|actionlint|trivy|grype|osv-scanner|gitleaks|trufflehog|semgrep|snyk|npm\s+audit|codeql|checkov|kics|conftest|scorecard|sonar-scanner|lhci|pa11y-ci)\b/i;
const GATE_ACTION_RE = /(castle|zizmor|trivy|grype|osv-scanner|gitleaks|trufflehog|semgrep|snyk|codeql-action|checkov|kics|scorecard|sonarqube|sonarcloud|lighthouse-ci|dependency-review)/i;

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

function toPosix(p) { return p.split(path.sep).join('/'); }
function str(v) { return typeof v === 'string' ? v : (v === null || v === undefined ? '' : String(v)); }
function isFalse(v) { return str(v).trim().toLowerCase() === 'false'; }
function isTrueish(v) { return /^(true|yes|1)$/i.test(str(v).trim()); }
function maxSeverity(a, b) { return SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] ? a : b; }

/** Trigger names of a workflow (`on:` as string, list or mapping). */
function triggersOf(doc) {
  const on = doc ? (doc.on !== undefined ? doc.on : doc.true) : undefined;
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.map(str);
  if (isMap(on)) return Object.keys(on);
  return [];
}

/** All `${{ ... }}` expressions in a string, with their offsets. */
function expressionsIn(text) {
  const out = [];
  const s = str(text);
  let idx = 0;
  while ((idx = s.indexOf('${{', idx)) !== -1) {
    const end = s.indexOf('}}', idx + 3);
    if (end === -1) break;
    out.push({ expr: s.slice(idx + 3, end).trim(), offset: idx });
    idx = end + 2;
  }
  return out;
}

/** Context references (`github.event.issue.title`, `inputs.x`, ...) used in an expression. */
function contextRefs(expr) {
  const norm = expr
    .replace(/\[\s*'([^']*)'\s*\]/g, '.$1')
    .replace(/\[\s*"([^"]*)"\s*\]/g, '.$1')
    .replace(/\[\s*\*\s*\]/g, '.*')
    .replace(/\[\s*\d+\s*\]/g, '.*');
  const refs = [];
  const re = /\b(github|inputs|steps|env|needs|matrix|vars|secrets|jobs)((?:\.(?:\*|[A-Za-z_][A-Za-z0-9_-]*))*)/g;
  let m;
  while ((m = re.exec(norm)) !== null) {
    // Skip property names inside string literals ('github.event' as text is not a reference).
    const before = norm.slice(0, m.index);
    const quotes = (before.match(/'/g) || []).length;
    if (quotes % 2 === 1) continue;
    refs.push((m[1] + m[2]).toLowerCase());
  }
  return refs;
}

/** True when the whole expression evaluates to a boolean (safe to interpolate). */
function isBooleanExpression(expr) {
  const e = expr.trim();
  if (/^!?\s*(contains|startswith|endswith|always|success|failure|cancelled)\s*\(/i.test(e) && !/\|\||&&/.test(e)) return true;
  if (/(==|!=|<=|>=|<|>)/.test(e) && !/\|\||&&/.test(e)) return true;
  return false;
}

function classifyRef(ref) {
  if (UNTRUSTED_CONTEXT_PATTERNS.some(re => re.test(ref))) return 'untrusted';
  if (UNTRUSTED_OBJECT_PATTERNS.some(re => re.test(ref))) return 'untrusted-object';
  if (/^tojson\(/.test(ref)) return 'untrusted-object';
  if (SEMI_TRUSTED_PATTERNS.some(re => re.test(ref))) return 'semi';
  return 'other';
}

/** Parses `owner/repo[/path]@ref` of a `uses:` value. */
function parseUses(uses) {
  const u = str(uses).trim();
  if (u === '') return { kind: 'empty' };
  if (u.startsWith('./') || u.startsWith('.\\')) return { kind: 'local' };
  if (u.startsWith('docker://')) return { kind: 'docker', image: u.slice('docker://'.length) };
  const at = u.lastIndexOf('@');
  if (at === -1) return { kind: 'remote', owner: u.split('/')[0].toLowerCase(), repo: u, ref: null };
  const target = u.slice(0, at);
  const ref = u.slice(at + 1);
  return { kind: 'remote', owner: target.split('/')[0].toLowerCase(), repo: target, ref, isReusableWorkflow: /\/\.github\/workflows\//.test(target) };
}

function isFullSha(ref) { return /^[0-9a-f]{40}$/i.test(ref) || /^[0-9a-f]{64}$/i.test(ref); }

/** Image reference classification: digest | tagged | latest | expression. */
function classifyImage(image) {
  const img = str(image).trim();
  if (img === '') return null;
  if (img.includes('${{')) return 'expression';
  if (/@sha256:[0-9a-f]{64}$/i.test(img)) return 'digest';
  const lastSegment = img.split('/').pop();
  if (!lastSegment.includes(':')) return 'latest';
  const tag = lastSegment.split(':').pop();
  return tag.toLowerCase() === 'latest' ? 'latest' : 'tagged';
}

function checkoutMajor(ref) {
  const m = /^v(\d+)/i.exec(str(ref));
  return m ? Number(m[1]) : null;
}

function isCheckout(parsed) {
  return parsed.kind === 'remote' && /^actions\/checkout$/i.test(parsed.repo);
}

function uploadsWorkspaceOrGit(step) {
  const p = parseUses(step.uses);
  if (p.kind !== 'remote' || !/^actions\/upload-artifact$/i.test(p.repo)) return false;
  const w = isMap(step.with) ? step.with : {};
  const paths = str(w.path).split('\n').map(s => s.trim()).filter(Boolean);
  if (paths.some(x => /(^|\/)\.git(\/|$)/.test(x))) return true;
  const rootLike = paths.some(x => /^(\.|\.\/|\*|\*\*|\.\/\*|\.\/\*\*|\$\{\{\s*github\.workspace\s*\}\}\/?)$/.test(x));
  if (!rootLike) return false;
  // upload-artifact >= v4.4 skips hidden files (.git) unless include-hidden-files is true.
  const major = checkoutMajor(p.ref);
  return isTrueish(w['include-hidden-files']) || (major !== null && major < 4);
}

// ---------------------------------------------------------------------------------------------
// Document analysis
// ---------------------------------------------------------------------------------------------

/**
 * Analyzes one parsed workflow or action document.
 *
 * @param {Object} doc parsed YAML (yaml-lite)
 * @param {string} file repository-relative path (for findings)
 * @param {'workflow'|'action'} kind
 * @param {Object} [policy] { refPinOwners: string[] }
 * @returns {Array<Object>} findings
 */
function analyzeWorkflowDocument(doc, file, kind, policy = {}) {
  const findings = [];
  const refPinOwners = new Set((policy.refPinOwners || DEFAULT_REF_PIN_OWNERS).map(s => String(s).toLowerCase()));
  if (!isMap(doc)) return findings;
  const add = (f) => findings.push({ file, ...f });

  const triggers = kind === 'workflow' ? triggersOf(doc) : ['workflow_call'];
  const privileged = triggers.filter(t => PRIVILEGED_TRIGGERS.has(t));
  const external = kind === 'action' || triggers.some(t => EXTERNAL_TRIGGERS.has(t));
  const prCode = triggers.some(t => PR_CODE_TRIGGERS.has(t));

  if (kind === 'workflow') {
    for (const t of privileged.filter(t => t !== 'issue_comment')) {
      add({ rule: 'dangerous-trigger', severity: 'LOW', line: lineOf(doc, 'on'), job: null, step: null,
        description: `Workflow uses the "${t}" trigger, which runs with the base repository's secrets and token.`,
        remediation: 'Prefer pull_request / workflow_call; if unavoidable, never execute PR-controlled code or artifacts in it.' });
    }
  }

  // ---- Workflow-level env and permissions ----------------------------------------------------
  checkEnvForInsecureCommands(doc.env, doc, 'env', null, null, add);
  if (kind === 'workflow') checkPermissions(doc, privileged, add);

  // ---- Jobs / composite steps ------------------------------------------------------------------
  const jobs = [];
  if (kind === 'workflow' && isMap(doc.jobs)) {
    for (const [jobId, job] of Object.entries(doc.jobs)) if (isMap(job)) jobs.push({ jobId, job, jobLine: lineOf(doc.jobs, jobId) });
  } else if (kind === 'action' && isMap(doc.runs)) {
    const runs = doc.runs;
    if (str(runs.using).toLowerCase() === 'docker' && str(runs.image).startsWith('docker://')) {
      checkImage(str(runs.image).slice('docker://'.length), 'runs.image', lineOf(runs, 'image'), null, add);
    }
    if (Array.isArray(runs.steps)) jobs.push({ jobId: '(composite)', job: { steps: runs.steps }, jobLine: lineOf(doc, 'runs') });
  }

  for (const { jobId, job, jobLine } of jobs) {
    checkEnvForInsecureCommands(job.env, job, 'env', jobId, null, add);

    // Reusable workflow call at job level.
    if (job.uses !== undefined) {
      checkUses(job.uses, lineOf(job, 'uses'), jobId, null, refPinOwners, add);
      if (str(job.secrets).trim().toLowerCase() === 'inherit') {
        const local = parseUses(job.uses).kind === 'local';
        add({ rule: 'secrets-inherit', severity: local ? 'LOW' : 'HIGH', line: lineOf(job, 'secrets'), job: jobId, step: null,
          cqs_control_id: local ? null : 'SEC-05.1',
          description: `Job passes ALL repository secrets (secrets: inherit) to ${local ? 'a local' : 'an external'} reusable workflow "${str(job.uses)}".`,
          remediation: 'List only the secrets the called workflow needs under `secrets:`.' });
      }
    }

    // Runner.
    const runsOn = job['runs-on'];
    const labels = Array.isArray(runsOn) ? runsOn.map(str) : (isMap(runsOn) ? [].concat(runsOn.labels || []).map(str) : [str(runsOn)]);
    if (labels.some(l => l.trim().toLowerCase() === 'self-hosted')) {
      add({ rule: 'self-hosted-runner', severity: prCode ? 'HIGH' : 'LOW', line: lineOf(job, 'runs-on') || jobLine, job: jobId, step: null,
        description: prCode
          ? `Self-hosted runner used by a workflow reachable from pull-request style triggers (${triggers.filter(t => PR_CODE_TRIGGERS.has(t)).join(', ')}).`
          : 'Self-hosted runner in use (review isolation; use ephemeral runners).',
        remediation: 'Never run untrusted PR code on persistent self-hosted runners; use ephemeral, isolated runners in a separate runner group.' });
    }

    // Containers / services.
    if (job.container !== undefined) {
      const c = job.container;
      checkImage(isMap(c) ? c.image : c, 'container', lineOf(job, 'container'), jobId, add);
      if (isMap(c)) checkCredentials(c.credentials, jobId, lineOf(job, 'container'), add);
    }
    if (isMap(job.services)) {
      for (const [svc, def] of Object.entries(job.services)) {
        checkImage(isMap(def) ? def.image : def, `services.${svc}`, lineOf(job.services, svc), jobId, add);
        if (isMap(def)) checkCredentials(def.credentials, jobId, lineOf(job.services, svc), add);
      }
    }

    // Job-level `if:` bot checks.
    checkBotCondition(job.if, lineOf(job, 'if'), jobId, null, prCode, add);

    const steps = Array.isArray(job.steps) ? job.steps : [];
    const stepInfos = steps.map((s, idx) => ({ step: isMap(s) ? s : {}, idx, line: lineOf(steps, idx), id: isMap(s) ? str(s.name || s.id || s.uses || `#${idx + 1}`) : `#${idx + 1}` }));

    // Pass 1: per-step checks.
    let untrustedCheckout = null; // first step that brings PR code onto the runner (privileged triggers)
    let downloadedArtifact = null;
    const checkouts = [];
    for (const si of stepInfos) {
      const { step, line } = si;
      const stepLabel = si.id;
      checkEnvForInsecureCommands(step.env, step, 'env', jobId, stepLabel, add);
      checkBotCondition(step.if, lineOf(step, 'if') || line, jobId, stepLabel, prCode, add);
      checkGateBypass(step, line, jobId, stepLabel, add);

      if (step.uses !== undefined) {
        const parsed = checkUses(step.uses, lineOf(step, 'uses') || line, jobId, stepLabel, refPinOwners, add);
        const w = isMap(step.with) ? step.with : {};
        if (isCheckout(parsed)) {
          checkouts.push(si);
          const refText = `${str(w.ref)} ${str(w.repository)}`;
          const unsafeOptIn = isTrueish(w['allow-unsafe-pr-checkout']);
          if (privileged.length > 0 && (UNTRUSTED_REF_RE.test(refText) || unsafeOptIn)) {
            untrustedCheckout = untrustedCheckout || { si, how: unsafeOptIn ? 'allow-unsafe-pr-checkout: true' : `ref/repository "${refText.trim()}"` };
          } else if (unsafeOptIn) {
            add({ rule: 'untrusted-checkout', severity: 'HIGH', line: lineOf(step, 'with') || line, job: jobId, step: stepLabel,
              description: 'actions/checkout explicitly opts out of fork-checkout protection (allow-unsafe-pr-checkout: true).',
              remediation: 'Remove allow-unsafe-pr-checkout unless the checked-out code is only ever read as data.' });
          }
        }
        if (parsed.kind === 'remote' && /^(actions\/download-artifact|dawidd6\/action-download-artifact)$/i.test(parsed.repo) &&
            triggers.includes('workflow_run')) {
          const wtxt = Object.values(w).map(str).join(' ');
          if (/github\.event\.workflow_run\.(id|workflow_id|head_sha)/.test(wtxt) || /^dawidd6\//i.test(parsed.repo) || w['run-id'] !== undefined) {
            downloadedArtifact = downloadedArtifact || si;
          }
        }
        if (parsed.kind === 'remote' && /^actions\/github-script$/i.test(parsed.repo)) {
          checkInjection(w.script, lineOf(w, 'script') || line, jobId, stepLabel, triggers, kind, add, 'github-script');
        }
      }

      if (step.run !== undefined) {
        const run = str(step.run);
        const runLine = lineOf(step, 'run') || line;
        checkInjection(run, runLine, jobId, stepLabel, triggers, kind, add, 'run');
        for (const re of CURL_PIPE_RES) {
          if (re.test(run)) {
            add({ rule: 'curl-pipe-shell', severity: 'HIGH', line: runLine, job: jobId, step: stepLabel, cqs_control_id: 'MNT-02.1',
              description: 'Remote script downloaded and piped straight into an interpreter (unpinned, unverified code).',
              remediation: 'Download a pinned version, verify its checksum/signature, then execute it; or use a SHA-pinned action.' });
            break;
          }
        }
        if (/::set-env\s|::add-path::/.test(run)) {
          add({ rule: 'insecure-commands', severity: 'HIGH', line: runLine, job: jobId, step: stepLabel,
            description: 'Deprecated workflow commands ::set-env / ::add-path allow environment injection.',
            remediation: 'Write to $GITHUB_ENV / $GITHUB_PATH files instead, and never with untrusted values.' });
        }
        if (privileged.length > 0 && /\bGITHUB_(ENV|PATH)\b/.test(run)) {
          add({ rule: 'github-env-injection', severity: 'HIGH', line: runLine, job: jobId, step: stepLabel,
            description: `Step writes to GITHUB_ENV/GITHUB_PATH in a workflow triggered by ${privileged.join(', ')}; attacker data there becomes code (LD_PRELOAD, PATH, NODE_OPTIONS).`,
            remediation: 'Use step outputs instead of GITHUB_ENV in privileged workflows, or validate values strictly.' });
        }
        if (/\btojson\s*\(\s*secrets\s*\)|\bsecrets\s*\[/i.test(run)) {
          add({ rule: 'overprovisioned-secrets', severity: 'HIGH', line: runLine, job: jobId, step: stepLabel, cqs_control_id: 'SEC-05.1',
            description: 'Step expands the whole secrets context (toJSON(secrets) or dynamic secrets[...]).',
            remediation: 'Reference only the individual secrets the step needs.' });
        }
        checkAdhocInstall(run, runLine, jobId, stepLabel, add);
        if (privileged.length > 0 && RUN_CHECKOUT_RE.test(run)) {
          untrustedCheckout = untrustedCheckout || { si, how: 'shell checkout of PR head (gh pr checkout / git fetch pull/...)' };
        }
      }
    }

    // Pass 2: pwn request — untrusted code on a privileged runner, then executed.
    if (untrustedCheckout) {
      const after = stepInfos.slice(untrustedCheckout.si.idx + 1);
      const BUILD_RE = /\b(npm|npx|yarn|pnpm|make|bash|sh|python3?|node|go|cargo|mvn|gradle|pip3?|\.\/)/;
      let executes = after.some(s => s.step.run !== undefined || parseUses(s.step.uses).kind === 'local');
      if (!executes && untrustedCheckout.si.step.run !== undefined) {
        const parts = str(untrustedCheckout.si.step.run).split(RUN_CHECKOUT_RE);
        executes = BUILD_RE.test(parts.slice(1).join(' ').split('\n').slice(1).join('\n'));
      }
      add({ rule: 'untrusted-checkout', severity: executes ? 'CRITICAL' : 'HIGH', line: untrustedCheckout.si.line, job: jobId, step: untrustedCheckout.si.id,
        gate_breaker: executes ? 'GB-03' : null,
        description: `"Pwn request": ${privileged.join(', ')} workflow brings pull-request code onto a privileged runner via ${untrustedCheckout.how}${executes ? ' and later steps execute it' : ''}.`,
        remediation: 'Split into an unprivileged pull_request workflow that builds/tests and a privileged one that only consumes inert data; never execute PR code with secrets or a write token.' });
    }
    if (downloadedArtifact) {
      const after = stepInfos.slice(downloadedArtifact.idx + 1);
      if (after.some(s => s.step.run !== undefined || parseUses(s.step.uses).kind === 'local')) {
        add({ rule: 'artifact-poisoning', severity: 'HIGH', line: downloadedArtifact.line, job: jobId, step: downloadedArtifact.id,
          description: 'workflow_run job downloads artifacts produced by the triggering (possibly fork) run and later executes steps; artifacts are attacker-controlled.',
          remediation: 'Treat downloaded artifacts as data: extract to a temp dir, validate strictly, never execute or source them.' });
      }
    }

    // Pass 3: credential persistence (artipacked).
    for (const co of checkouts) {
      const w = isMap(co.step.with) ? co.step.with : {};
      if (isFalse(w['persist-credentials'])) continue;
      const major = checkoutMajor(parseUses(co.step.uses).ref);
      const credsInTemp = major !== null && major >= 6;
      const after = stepInfos.slice(co.idx + 1);
      const uploader = after.find(s => uploadsWorkspaceOrGit(s.step));
      const laterRuns = after.some(s => s.step.run !== undefined);
      let severity = 'LOW';
      let extra = '';
      if (uploader && !credsInTemp) { severity = 'HIGH'; extra = ` and step "${uploader.id}" uploads the workspace/.git as an artifact (token leaks to anyone who can download it)`; }
      else if (laterRuns && (privileged.length > 0 || prCode)) severity = credsInTemp ? 'LOW' : 'MEDIUM';
      else if (laterRuns) severity = credsInTemp ? 'INFO' : 'LOW';
      add({ rule: 'artipacked', severity, line: co.line, job: jobId, step: co.id, cqs_control_id: severity === 'HIGH' ? 'SEC-05.1' : null,
        description: `actions/checkout persists the GITHUB_TOKEN on disk (persist-credentials not false)${extra}.`,
        remediation: 'Set `persist-credentials: false` on actions/checkout unless a later step must push with git.' });
    }
  }

  return findings;
}

function checkUses(uses, line, jobId, stepLabel, refPinOwners, add) {
  const parsed = parseUses(uses);
  if (parsed.kind === 'docker') {
    checkImage(parsed.image, 'uses: docker://', line, jobId, add, stepLabel);
  } else if (parsed.kind === 'remote') {
    if (str(uses).includes('${{')) {
      add({ rule: 'unpinned-uses', severity: 'HIGH', line, job: jobId, step: stepLabel, cqs_control_id: 'MNT-02.1',
        description: `uses: "${str(uses)}" is built from an expression (cannot be pinned or reviewed).`,
        remediation: 'Use a literal owner/repo@<40-hex commit SHA>.' });
    } else if (!parsed.ref) {
      add({ rule: 'unpinned-uses', severity: 'HIGH', line, job: jobId, step: stepLabel, cqs_control_id: 'MNT-02.1',
        description: `uses: "${str(uses)}" has no ref at all.`, remediation: 'Pin to a full 40-hex commit SHA (add the version as a comment).' });
    } else if (!isFullSha(parsed.ref)) {
      const shortSha = /^[0-9a-f]{7,39}$/i.test(parsed.ref);
      const firstParty = refPinOwners.has(parsed.owner);
      const severity = shortSha ? 'HIGH' : (firstParty ? 'LOW' : 'HIGH');
      add({ rule: 'unpinned-uses', severity, line, job: jobId, step: stepLabel, cqs_control_id: severity === 'HIGH' ? 'MNT-02.1' : null,
        description: shortSha
          ? `uses: "${str(uses)}" is pinned to an abbreviated SHA (ambiguous; can collide with an attacker fork commit).`
          : `${parsed.isReusableWorkflow ? 'Reusable workflow' : 'Action'} "${parsed.repo}" is pinned to the mutable ref "${parsed.ref}"${firstParty ? ' (first-party owner; allowed by default policy, still recommended to SHA-pin)' : ' — a moved tag/branch silently changes the code that runs with your secrets (tj-actions/changed-files, March 2025)'}.`,
        remediation: 'Pin to the full 40-hex commit SHA of a release tag and keep the version in a trailing comment; let Dependabot/Renovate (with a cooldown) bump it.' });
    }
  }
  return parsed;
}

function checkImage(image, where, line, jobId, add, stepLabel = null) {
  const cls = classifyImage(image);
  if (!cls || cls === 'digest' || cls === 'expression') return;
  add({ rule: 'unpinned-image', severity: cls === 'latest' ? 'MEDIUM' : 'LOW', line, job: jobId, step: stepLabel,
    description: `${where} image "${str(image)}" is not pinned to a sha256 digest${cls === 'latest' ? ' (implicit or explicit :latest)' : ''}.`,
    remediation: 'Reference the image as name@sha256:<digest>.' });
}

function checkCredentials(creds, jobId, line, add) {
  if (!isMap(creds)) return;
  const pw = str(creds.password);
  if (pw.trim() !== '' && !pw.includes('${{')) {
    add({ rule: 'hardcoded-container-credentials', severity: 'HIGH', line: lineOf(creds, 'password') || line, job: jobId, step: null, cqs_control_id: 'SEC-05.1',
      description: 'Container registry password is written literally in the workflow.',
      remediation: 'Use ${{ secrets.NAME }} (and rotate the exposed credential).' });
  }
}

function checkEnvForInsecureCommands(env, owner, key, jobId, stepLabel, add) {
  if (!isMap(env)) return;
  for (const [k, v] of Object.entries(env)) {
    if (k.toUpperCase() === 'ACTIONS_ALLOW_UNSECURE_COMMANDS' && (isTrueish(v) || str(v).includes('${{'))) {
      add({ rule: 'insecure-commands', severity: 'HIGH', line: lineOf(env, k) || lineOf(owner, key), job: jobId, step: stepLabel,
        description: 'ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables ::set-env/::add-path, letting any log line inject environment variables.',
        remediation: 'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use $GITHUB_ENV / $GITHUB_PATH.' });
    }
  }
}

function checkBotCondition(cond, line, jobId, stepLabel, prCode, add) {
  const c = str(cond);
  if (!prCode || c === '') return;
  if (/github\.(actor|triggering_actor)\s*==\s*['"][^'"]*\[bot\]['"]/i.test(c) || /['"][^'"]*\[bot\]['"]\s*==\s*github\.(actor|triggering_actor)/i.test(c)) {
    add({ rule: 'spoofable-bot-condition', severity: 'MEDIUM', line, job: jobId, step: stepLabel,
      description: 'Authorization based on github.actor == "...[bot]" can be spoofed (the actor of a re-run or synchronize event is not the PR author).',
      remediation: 'Check github.event.pull_request.user.login (and the event type) instead of github.actor.' });
  }
}

function checkGateBypass(step, line, jobId, stepLabel, add) {
  const run = str(step.run);
  const usesText = str(step.uses);
  const isGate = (run !== '' && GATE_TOOL_RE.test(run)) || (usesText !== '' && GATE_ACTION_RE.test(usesText));
  if (!isGate) return;
  const tool = (run.match(GATE_TOOL_RE) || usesText.match(GATE_ACTION_RE) || [''])[0];
  const isCastle = /castle/i.test(tool);
  const reasons = [];
  if (isTrueish(step['continue-on-error'])) reasons.push('continue-on-error: true');
  if (/^\s*(false|\$\{\{\s*false\s*\}\})\s*$/i.test(str(step.if))) reasons.push('if: false');
  if (run !== '') {
    for (const l of run.split('\n')) {
      if (GATE_TOOL_RE.test(l) && /(\|\|\s*(true|:|exit\s+0)\b|;\s*exit\s+0\b|\|\|\s*echo\b)/.test(l)) { reasons.push('failure swallowed with `|| true` / `exit 0`'); break; }
    }
    if (/^\s*set\s+\+e\b/m.test(run)) reasons.push('`set +e` before the gate');
  }
  if (reasons.length === 0) return;
  add({ rule: 'gate-bypass', severity: isCastle ? 'HIGH' : 'MEDIUM', line: lineOf(step, 'continue-on-error') || lineOf(step, 'run') || line, job: jobId, step: stepLabel,
    description: `Security gate "${tool}" cannot block the pipeline: ${reasons.join(', ')}.`,
    remediation: 'Let the gate step fail the job, and make the job a required status check (bypass only through a signed, time-boxed waiver).' });
}

function checkAdhocInstall(run, line, jobId, stepLabel, add) {
  const lines = run.split('\n');
  for (const l of lines) {
    const t = l.trim();
    if (/^(sudo\s+)?npm\s+(install|i)\b(?![^#]*--(no-save|dry-run))/.test(t) && !/\bnpm\s+(install|i)\s+-g\s+\S+@\d/.test(t) && !/\bnpm\s+(install|i)\s+--global\s+\S+@\d/.test(t)) {
      add({ rule: 'adhoc-install', severity: 'LOW', line, job: jobId, step: stepLabel,
        description: `"${t.slice(0, 80)}" resolves versions at build time instead of from the lockfile.`,
        remediation: 'Use `npm ci` (with --ignore-scripts where possible); install global tools with an exact version.' });
      return;
    }
    if (/^npx\s+(-y\s+|--yes\s+)?(?!-)[^\s@]+(\s|$)/.test(t) && !/^npx\s+(-y\s+|--yes\s+)?\S+@\d/.test(t)) {
      add({ rule: 'adhoc-install', severity: 'LOW', line, job: jobId, step: stepLabel,
        description: `"${t.slice(0, 80)}" runs an unversioned package from the registry.`,
        remediation: 'Pin the version (npx pkg@1.2.3) or add the tool to devDependencies.' });
      return;
    }
    if (/^(sudo\s+)?pip3?\s+install\s+(?!-r\b|--requirement\b|-e\b|\.)/.test(t) && !/==/.test(t) && !/--require-hashes/.test(t)) {
      add({ rule: 'adhoc-install', severity: 'LOW', line, job: jobId, step: stepLabel,
        description: `"${t.slice(0, 80)}" installs Python packages without exact versions.`,
        remediation: 'Install from a hashed requirements file (pip install --require-hashes -r requirements.txt).' });
      return;
    }
  }
}

function checkInjection(code, line, jobId, stepLabel, triggers, kind, add, where) {
  const text = str(code);
  if (!text.includes('${{')) return;
  const reachable = kind === 'action' || triggers.some(t => EXTERNAL_TRIGGERS.has(t));
  const seen = new Set();
  const multiline = text.includes('\n');
  for (const { expr, offset } of expressionsIn(text)) {
    if (isBooleanExpression(expr)) continue;
    // Block scalars start on the line after the key: point at the exact source line.
    const exprLine = line && multiline ? line + 1 + (text.slice(0, offset).match(/\n/g) || []).length : line;
    const lower = expr.toLowerCase();
    const refs = contextRefs(expr);
    if (/tojson\s*\(\s*github\.event\s*\)/.test(lower)) refs.push('github.event');
    for (const ref of refs) {
      const cls = classifyRef(ref);
      const key = `${cls}:${ref}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (cls === 'untrusted' || cls === 'untrusted-object') {
        const severity = cls === 'untrusted' ? (reachable ? 'CRITICAL' : 'HIGH') : 'HIGH';
        add({ rule: 'template-injection', severity, line: exprLine, job: jobId, step: stepLabel, gate_breaker: severity === 'CRITICAL' ? 'GB-03' : null,
          context: ref,
          description: `Attacker-controlled "${ref}" is expanded with \${{ }} directly inside ${where === 'run' ? 'a run: script' : 'actions/github-script code'} (script injection).`,
          remediation: 'Pass the value through an environment variable (env: TITLE: ${{ ... }}) and use "$TITLE" quoted in the script.' });
      } else if (cls === 'semi') {
        add({ rule: 'template-injection', severity: 'MEDIUM', line: exprLine, job: jobId, step: stepLabel, context: ref,
          description: `"${ref}" (caller/dispatcher-controlled) is expanded with \${{ }} inside ${where === 'run' ? 'a run: script' : 'github-script code'}.`,
          remediation: 'Pass inputs through env: and validate them (allow-list regex) before use.' });
      }
    }
  }
}

function checkPermissions(doc, privileged, add) {
  const jobs = isMap(doc.jobs) ? Object.entries(doc.jobs).filter(([, j]) => isMap(j)) : [];
  const topPerm = doc.permissions;
  const describeWrite = (perm) => {
    if (typeof perm === 'string') return perm.trim().toLowerCase() === 'write-all' ? ['write-all'] : [];
    if (!isMap(perm)) return [];
    return Object.entries(perm).filter(([, v]) => str(v).trim().toLowerCase() === 'write').map(([k]) => k);
  };
  if (topPerm === undefined) {
    const jobsWithout = jobs.filter(([, j]) => j.permissions === undefined && j.uses === undefined).map(([id]) => id);
    if (jobsWithout.length > 0) {
      add({ rule: 'excessive-permissions', severity: privileged.length > 0 ? 'HIGH' : 'MEDIUM', line: 1, job: null, step: null,
        description: `No top-level permissions: block and job(s) ${jobsWithout.join(', ')} declare none: the GITHUB_TOKEN gets the repository default (write-all on older/org-default settings).`,
        remediation: 'Add `permissions: {}` (or contents: read) at the top and grant per-job scopes.' });
    }
  } else {
    const writes = describeWrite(topPerm);
    if (writes.includes('write-all')) {
      add({ rule: 'excessive-permissions', severity: 'HIGH', line: lineOf(doc, 'permissions'), job: null, step: null,
        description: 'Top-level `permissions: write-all`.', remediation: 'Use `permissions: {}` at the top and least-privilege per job.' });
    } else if (writes.length > 0) {
      add({ rule: 'excessive-permissions', severity: privileged.length > 0 ? 'HIGH' : 'MEDIUM', line: lineOf(doc, 'permissions'), job: null, step: null,
        description: `Top-level permissions grant write scopes to every job: ${writes.join(', ')}.`,
        remediation: 'Keep the top level read-only and move write scopes to the single job that needs them.' });
    }
  }
  for (const [id, job] of jobs) {
    if (describeWrite(job.permissions).includes('write-all')) {
      add({ rule: 'excessive-permissions', severity: 'HIGH', line: lineOf(job, 'permissions'), job: id, step: null,
        description: `Job "${id}" uses permissions: write-all.`, remediation: 'Grant only the specific scopes the job needs.' });
    }
  }
}

/** Text-only fallback for files the safe parser could not read. */
function textFallbackFindings(text, file) {
  const findings = [];
  const lines = String(text).split(/\r?\n/);
  lines.forEach((l, i) => {
    for (const { expr } of expressionsIn(l)) {
      if (isBooleanExpression(expr)) continue;
      const bad = contextRefs(expr).find(r => classifyRef(r) === 'untrusted');
      if (bad) {
        findings.push({ file, rule: 'template-injection', severity: 'HIGH', line: i + 1, job: null, step: null, context: bad,
          description: `Unparsed workflow expands attacker-controlled "${bad}" (context could not be confirmed).`,
          remediation: 'Fix the YAML so it can be analyzed, and pass the value through env:.' });
      }
    }
  });
  return findings;
}

/**
 * Parses and analyzes workflow/action text.
 * @returns {{ findings: Array<Object>, parse_error: string|null }}
 */
function analyzeWorkflowText(text, file, kind = 'workflow', policy = {}) {
  let doc;
  try {
    doc = parseYaml(text);
  } catch (err) {
    const findings = textFallbackFindings(text, file);
    findings.push({ file, rule: 'unparseable-workflow', severity: 'MEDIUM', line: err.line || null, job: null, step: null,
      description: `Workflow could not be parsed safely: ${err.message}`, remediation: 'Simplify the YAML (avoid complex keys / multiple documents).' });
    return { findings, parse_error: err.message };
  }
  if (kind === 'workflow' && !isMap(doc)) return { findings: [], parse_error: null };
  return { findings: analyzeWorkflowDocument(doc, file, kind, policy), parse_error: null };
}

/**
 * Lists workflow and action files of a repository (relative paths), without following
 * symlinks out of the workspace. Only `.github/workflows` top level is read by GitHub.
 */
function collectWorkflowFiles(root) {
  const out = [];
  const issues = [];
  let realRoot;
  try { realRoot = fs.realpathSync(path.resolve(root)); } catch (e) { return { files: out, issues: [{ type: 'ROOT_UNRESOLVABLE', path: String(root) }] }; }

  const consider = (abs, kind) => {
    const containment = validatePathWithinWorkspace(realRoot, abs);
    if (!containment.safe) { issues.push({ type: 'SYMLINK_ESCAPE', path: abs }); return; }
    let st;
    try { st = fs.statSync(abs); } catch (e) { return; }
    if (!st.isFile()) return;
    if (out.length >= MAX_WORKFLOW_FILES) { issues.push({ type: 'MAX_TOTAL_FILES', limit: MAX_WORKFLOW_FILES, path: abs }); return; }
    out.push({ abs, rel: toPosix(path.relative(realRoot, abs)), kind });
  };

  const wfDir = path.join(realRoot, '.github', 'workflows');
  try {
    for (const e of fs.readdirSync(wfDir).sort()) if (/\.ya?ml$/i.test(e)) consider(path.join(wfDir, e), 'workflow');
  } catch (e) { /* no workflows */ }
  for (const n of ['action.yml', 'action.yaml']) {
    if (fs.existsSync(path.join(realRoot, n))) consider(path.join(realRoot, n), 'action');
  }
  const walkActions = (dir, depth) => {
    if (depth > 4) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const abs = path.join(dir, e.name);
      if (e.isDirectory()) walkActions(abs, depth + 1);
      else if (/^action\.ya?ml$/i.test(e.name)) consider(abs, 'action');
    }
  };
  walkActions(path.join(realRoot, '.github', 'actions'), 0);
  return { files: out, issues };
}

function summarize(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

class WorkflowSecurityProbe extends BaseAnalyzer {
  constructor() {
    super(PROBE_NAME, '1.0.0');
  }

  analyze(targetDir, options = {}) {
    const policy = options.workflowPolicy || {};
    const { files, issues } = collectWorkflowFiles(targetDir);
    for (const issue of issues) this._integrityIssues.push({ ...issue, probe: this.name });

    const findings = [];
    const parseErrors = [];
    let scanned = 0;
    for (const f of files) {
      const text = this.safeReadFile(f.abs, MAX_WORKFLOW_BYTES);
      if (text === null) continue; // recorded as an integrity issue by safeReadFile
      scanned++;
      const res = analyzeWorkflowText(text, f.rel, f.kind, policy);
      if (res.parse_error) {
        parseErrors.push({ file: f.rel, error: res.parse_error });
        // Fail closed: an unreadable workflow is not evidence that it is safe.
        this._integrityIssues.push({ type: 'UNPARSEABLE_CONFIG', limit: null, path: f.abs, probe: this.name });
      }
      findings.push(...res.findings);
    }

    findings.sort((a, b) => (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) || a.file.localeCompare(b.file) || ((a.line || 0) - (b.line || 0)));

    const controls = {};
    const gateEvidence = {};
    const toFinding = f => ({ file: f.file, line: f.line, rule: `CI-WF:${f.rule}`, description: f.description, severity: f.severity, job: f.job, step: f.step });
    const mnt = findings.filter(f => f.cqs_control_id === 'MNT-02.1' && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.HIGH);
    if (mnt.length > 0) {
      controls['MNT-02.1'] = { status: 'FAIL', details: `${mnt.length} unpinned or unverified CI dependency(ies) in GitHub Actions (mutable action refs / remote scripts).`, findings: mnt.map(toFinding) };
    }
    const sec = findings.filter(f => f.cqs_control_id === 'SEC-05.1' && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER.HIGH);
    if (sec.length > 0) {
      controls['SEC-05.1'] = { status: 'FAIL', details: `${sec.length} CI credential-exposure pattern(s) in GitHub Actions.`, findings: sec.map(toFinding) };
    }
    const critical = findings.filter(f => f.gate_breaker === 'GB-03');
    if (critical.length > 0) {
      gateEvidence['GB-03'] = true;
      gateEvidence['GB-03_details'] = `Gate Breaker Triggered: ${critical.length} critical CI injection pattern(s): ` +
        critical.slice(0, 5).map(f => `${f.rule} @ ${f.file}:${f.line}`).join('; ');
    }
    if (files.length > 0) {
      gateEvidence.ci_workflow_security = {
        schema: 'castle-gate/ci-workflow-security/v1',
        files_scanned: scanned,
        files: files.map(f => f.rel),
        parse_errors: parseErrors,
        severity_counts: summarize(findings),
        rules_triggered: Array.from(new Set(findings.map(f => f.rule))).sort(),
        critical: critical.slice(0, 20).map(f => ({ rule: f.rule, file: f.file, line: f.line, job: f.job }))
      };
    }

    return {
      scanned_files_count: scanned,
      controls,
      gate_evidence: gateEvidence,
      findings
    };
  }
}

module.exports = {
  WorkflowSecurityProbe,
  analyzeWorkflowText,
  analyzeWorkflowDocument,
  collectWorkflowFiles,
  parseUses,
  isFullSha,
  classifyImage,
  contextRefs,
  SEVERITY_ORDER
};
