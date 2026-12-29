/**
 * Castle Security & Quality Gate — Native Secrets Probe (SEC-05.1 "Zero Exposed Secrets", GB-02).
 *
 * Runs castle-gate/secrets in an isolated worker process (hard timeout) over the working tree and
 * the full reachable git history. Verdict (fail closed):
 *   - any non-allowlisted finding (tree or history)             => SEC-05.1 FAIL, GB-02 triggered
 *   - worker error / timeout / regex budget / decode budget     => UNEXECUTED + integrity issue
 *   - working tree truncated (size, count, depth, symlink ...)  => UNEXECUTED + integrity issue
 *   - no .git in the target                                     => UNEXECUTED (history unaudited)
 *   - shallow or commit-capped history at C4+ (or unknown level) => UNEXECUTED unless at least the
 *     operator depth (default 100 commits on the first-parent chain, which the central release
 *     bridge's `git fetch --depth=101` provides) was scanned
 *   - otherwise                                                  => PASS
 * Allowlisting is operator-only (--secrets-allowlist, fingerprints); repository files such as
 * .gitleaksignore, .secretsignore or .castlegaterc.json are never consulted.
 */

'use strict';

const path = require('path');
const { BaseAnalyzer } = require('./base-analyzer');
const { scanSecretsIsolated } = require('../secrets');
const reviewedHistory = require('./synthetic-history.json');

const STRICT_FROM = 4; // C4+
const DEFAULT_MIN_HISTORY_DEPTH = 100;

function levelNumber(level) {
  const m = /^C([1-6])$/i.exec(String(level || '').trim());
  return m ? Number(m[1]) : null;
}

class SecretsProbe extends BaseAnalyzer {
  constructor() {
    super('CastleSecretsProbe', '1.0.0');
  }

  analyze(targetDir, options = {}) {
    const level = levelNumber(options.gateLevel || options.level);
    const strict = level === null || level >= STRICT_FROM;
    const minDepth = Number.isSafeInteger(options.secretsMinHistoryDepth) && options.secretsMinHistoryDepth > 0
      ? options.secretsMinHistoryDepth : DEFAULT_MIN_HISTORY_DEPTH;
    const allowlist = options.secretsAllowlist && Array.isArray(options.secretsAllowlist.entries) ? options.secretsAllowlist : null;

    const run = scanSecretsIsolated(targetDir, {
      maxFileBytes: Number.isFinite(options.maxFileSizeBytes) && options.maxFileSizeBytes > 0 ? options.maxFileSizeBytes : undefined,
      maxCommits: options.secretsMaxCommits,
      minHistoryDepth: minDepth,
      timeoutMs: options.secretsTimeoutMs,
      hardKillGraceMs: options.secretsHardKillGraceMs,
      regexBudgetMs: options.secretsRegexBudgetMs,
      allowlist: allowlist ? { entries: allowlist.entries } : null,
      reviewedHistory,
      skipHistory: options.skipGitHistory === true
    });

    const controls = {};
    const gate_evidence = {};
    const errors = [];
    const issue = (type, extra = {}) => this._integrityIssues.push({ type, limit: null, path: null, probe: this.name, ...extra });

    if (!run.ok) {
      errors.push(`Secrets scan did not complete: ${run.error}`);
      issue(run.timed_out ? 'SECRETS_SCAN_TIMEOUT' : 'SECRETS_SCAN_ERROR');
      controls['SEC-05.1'] = { status: 'UNEXECUTED', unexecuted: true, details: `Native secrets scan did not complete (${run.timed_out ? 'timeout' : 'error'}); secret exposure is unverified.`, findings: [] };
      gate_evidence.secrets_scan = { complete: false, error: run.error, timed_out: !!run.timed_out };
      return { scanned_files_count: 0, controls, gate_evidence, findings: { secrets: [] }, errors };
    }

    const r = run.result;
    const h = r.history || {};
    const findings = r.findings || [];
    const unexecutedReasons = [];

    if (r.timed_out) { unexecutedReasons.push('scan timed out'); issue('SECRETS_SCAN_TIMEOUT'); }
    if ((r.regex_budget_events || []).length) {
      unexecutedReasons.push(`${r.regex_budget_events.length} rule(s) exceeded the per-regex time budget`);
      issue('SECRETS_REGEX_BUDGET', { path: abs(targetDir, r.regex_budget_events[0].file) });
    }
    if ((r.decode_truncated || []).length) {
      unexecutedReasons.push(`decoding budget exhausted in ${r.decode_truncated.length} file(s)`);
      issue('SECRETS_DECODE_BUDGET', { path: abs(targetDir, r.decode_truncated[0].file) });
    }
    for (const l of r.limits_hit || []) {
      this._integrityIssues.push({ type: l.type, limit: l.limit === undefined ? null : l.limit, path: l.source === 'worktree' ? abs(targetDir, l.path) : (l.path ? `git:${l.path}` : null), probe: this.name });
    }
    if ((r.limits_hit || []).length) unexecutedReasons.push(`${r.limits_hit.length} scan limit(s) hit (truncated evidence)`);
    if ((r.errors || []).length) { for (const e of r.errors) errors.push(`Secrets scan: ${e}`); unexecutedReasons.push('scanner errors'); }
    if (r.findings_dropped > 0) unexecutedReasons.push(`${r.findings_dropped} finding(s) beyond the report cap`);

    let historyVerdict;
    if (!h.available) {
      historyVerdict = h.reason === 'NOT_A_GIT_REPOSITORY'
        ? 'Target is not a git repository: commit history could not be audited.'
        : `Git history could not be audited (${h.reason || 'unknown'}).`;
      unexecutedReasons.push(historyVerdict);
    } else if (h.coverage === 'partial') {
      const depthOk = (h.first_parent_depth || 0) >= minDepth && (h.commits_scanned || 0) >= minDepth;
      h.depth_requirement_met = depthOk;
      if (strict && !depthOk) {
        historyVerdict = `History coverage is partial (${h.shallow ? 'shallow clone' : 'commit cap reached'}; ${h.first_parent_depth} first-parent commit(s) available, ${minDepth} required at C${STRICT_FROM}+).`;
        unexecutedReasons.push(historyVerdict);
      }
    }

    const summary = {
      schema: 'castle-gate/secrets-scan-evidence/v1',
      engine: r.engine,
      gate_level: level ? `C${level}` : null,
      strict_history: strict,
      worktree: r.worktree,
      history: {
        available: !!h.available, reason: h.reason || null, coverage: h.coverage || 'unavailable', shallow: !!h.shallow,
        commits_total: h.commits_total || 0, commits_scanned: h.commits_scanned || 0, first_parent_depth: h.first_parent_depth || 0,
        required_depth: minDepth, depth_requirement_met: h.depth_requirement_met !== undefined ? h.depth_requirement_met : (h.coverage === 'full'),
        blobs_scanned: h.blobs_scanned || 0, include_reflog: !!h.include_reflog, max_commits: h.max_commits || null
      },
      findings: findings.length,
      findings_by_source: { worktree: findings.filter(f => f.source === 'worktree').length, history: findings.filter(f => f.source === 'history').length },
      allowlisted: (r.allowlisted || []).length,
      operator_allowlist_sha256: allowlist && allowlist.sha256 ? allowlist.sha256 : null,
      reviewed_test_data: (r.reviewed_test_data || []).length,
      decoding_hits: r.decoding,
      guarded_matches: r.guarded_matches,
      duration_ms: r.duration_ms,
      complete: unexecutedReasons.length === 0
    };
    gate_evidence.secrets_scan = summary;

    if (findings.length > 0) {
      const hist = summary.findings_by_source.history;
      controls['SEC-05.1'] = {
        status: 'FAIL',
        details: `${findings.length} exposed secret(s) detected (${summary.findings_by_source.worktree} in the working tree, ${hist} in git history).` +
          (unexecutedReasons.length ? ` Scan also incomplete: ${unexecutedReasons.join('; ')}.` : ''),
        findings
      };
      gate_evidence['GB-02'] = true;
      gate_evidence['GB-02_details'] = `Gate Breaker Triggered: ${findings.length} exposed credential(s) found by the native secrets scanner (${hist} only in git history).`;
    } else if (unexecutedReasons.length) {
      controls['SEC-05.1'] = {
        status: 'UNEXECUTED', unexecuted: true,
        details: `No secrets found, but the evidence is incomplete: ${unexecutedReasons.join('; ')}`,
        findings: []
      };
    } else {
      controls['SEC-05.1'] = {
        status: 'PASS',
        details: `No exposed secrets in ${r.worktree.files_scanned} working-tree file(s) and ${summary.history.blobs_scanned} historical blob(s) across ` +
          `${summary.history.commits_scanned} commit(s) (${summary.history.coverage} history). ${summary.engine.rules_total} rules, decoding layers on.` +
          (summary.allowlisted ? ` ${summary.allowlisted} operator-allowlisted fingerprint(s).` : ''),
        findings: []
      };
    }

    return {
      scanned_files_count: r.worktree.files_scanned,
      controls,
      gate_evidence,
      findings: { secrets: findings },
      errors
    };
  }
}

function abs(root, rel) {
  return rel ? path.join(path.resolve(root), rel) : null;
}

module.exports = { SecretsProbe, levelNumber };
