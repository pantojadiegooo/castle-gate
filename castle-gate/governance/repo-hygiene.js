/**
 * Castle Security & Quality Gate — Repository Hygiene Self-Check (`castle-gate self-check`)
 *
 * Offline, Scorecard-style checks of a repository checkout (by default, the current directory;
 * point it at Castle Gate's own repository to check the gate itself). Our own implementation of
 * the ideas behind OpenSSF Scorecard checks (Apache-2.0) and Allstar policies (Apache-2.0); no
 * code copied. Checks that need the GitHub API (Branch-Protection, Code-Review, Signed-Releases,
 * Webhooks, Maintained) are reported as NOT_CHECKED_OFFLINE, never as passing.
 *
 * Checks (score 0..10, risk weight as in Scorecard: Critical 10, High 7.5, Medium 5, Low 2.5):
 *   Dangerous-Workflow     (Critical) untrusted checkout / template injection in workflows
 *   Token-Permissions      (High)     workflow GITHUB_TOKEN least privilege
 *   Binary-Artifacts       (High)     executables / compiled artifacts committed to the tree
 *   Dependency-Update-Tool (High)     Dependabot or Renovate configured
 *   Pinned-Dependencies    (Medium)   actions/images SHA-pinned, no curl|sh, npm ci, Dockerfile digests
 *   Security-Policy        (Medium)   SECURITY.md with contact and disclosure process
 *   License                (Low)      LICENSE file present
 *
 * Exit semantics (returned as `exit_code`):
 *   0  every check scored >= 5
 *   1  Dangerous-Workflow, Token-Permissions or Binary-Artifacts scored 0
 *   2  some other check scored below 5
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { validatePathWithinWorkspace } = require('../analyzers/security-guard');
const { collectWorkflowFiles, analyzeWorkflowText, parseUses, isFullSha } = require('../analyzers/workflow-security-probe');

const SCHEMA = 'castle-gate/self-check/v1';
const RISK_WEIGHT = { Critical: 10, High: 7.5, Medium: 5, Low: 2.5 };
const SKIP_DIRS = new Set(['.git', 'node_modules', '.castle', '.castle-gate', '.castle-remediation']);
const MAX_FILES = 20000;
const BINARY_EXTENSIONS = new Set(['.exe', '.dll', '.so', '.dylib', '.o', '.a', '.lib', '.obj', '.class', '.jar', '.war', '.ear',
  '.pyc', '.pyo', '.whl', '.egg', '.deb', '.rpm', '.msi', '.apk', '.dex', '.crx', '.iso', '.elf', '.bin', '.wasm', '.node',
  '.efi', '.drv', '.ocx', '.sys', '.par', '.gem', '.nupkg', '.app', '.dmg', '.pkg']);
const MAGIC = [
  { name: 'ELF', bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { name: 'PE/MZ', bytes: [0x4d, 0x5a] },
  { name: 'Mach-O', bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { name: 'Mach-O', bytes: [0xfe, 0xed, 0xfa, 0xcf] },
  { name: 'Mach-O', bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { name: 'Mach-O/Java class', bytes: [0xca, 0xfe, 0xba, 0xbe] },
  { name: 'WebAssembly', bytes: [0x00, 0x61, 0x73, 0x6d] }
];

function toPosix(p) { return p.split(path.sep).join('/'); }

function walk(root) {
  const files = [];
  let truncated = false;
  const visit = (dir, depth) => {
    if (depth > 20 || truncated) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const abs = path.join(dir, e.name);
      if (e.isSymbolicLink()) {
        if (!validatePathWithinWorkspace(root, abs).safe) continue;
        continue; // never follow links during the hygiene walk
      }
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) visit(abs, depth + 1); continue; }
      if (!e.isFile()) continue;
      if (files.length >= MAX_FILES) { truncated = true; return; }
      files.push(abs);
    }
  };
  visit(root, 0);
  return { files, truncated };
}

function readHead(abs, n) {
  let fd;
  try {
    fd = fs.openSync(abs, 'r');
    const buf = Buffer.alloc(n);
    const read = fs.readSync(fd, buf, 0, n, 0);
    return buf.subarray(0, read);
  } catch (e) {
    return Buffer.alloc(0);
  } finally {
    if (fd !== undefined) try { fs.closeSync(fd); } catch (e) { /* ignore */ }
  }
}

function result(name, risk, score, reason, details = []) {
  return { name, risk, score, reason, details };
}

function checkBinaryArtifacts(root, files) {
  const hits = [];
  for (const abs of files) {
    const rel = toPosix(path.relative(root, abs));
    const ext = path.extname(abs).toLowerCase();
    let why = null;
    if (BINARY_EXTENSIONS.has(ext)) why = `extension ${ext}`;
    else {
      const head = readHead(abs, 4);
      const m = MAGIC.find(mg => mg.bytes.every((b, i) => head[i] === b));
      if (m && m.name !== 'PE/MZ') why = `${m.name} magic bytes`;
      else if (m) {
        // "MZ" is only two bytes: require the PE signature at e_lfanew to avoid text false positives.
        const h = readHead(abs, 0x40);
        const peOff = h.length >= 0x40 ? h.readUInt32LE(0x3c) : 0;
        const pe = peOff > 0 && peOff < 4096 ? readHead(abs, peOff + 4).subarray(peOff, peOff + 4) : Buffer.alloc(0);
        if (pe.length === 4 && pe.toString('latin1') === 'PE\0\0') why = 'PE executable';
      }
    }
    if (why) hits.push(`${rel} (${why})`);
  }
  const score = Math.max(0, 10 - hits.length);
  return result('Binary-Artifacts', 'High', score,
    hits.length === 0 ? 'no binaries found in the repository' : `${hits.length} binary artifact(s) committed`, hits.slice(0, 50));
}

function checkSecurityPolicy(root) {
  const candidates = ['SECURITY.md', '.github/SECURITY.md', 'docs/SECURITY.md', 'SECURITY.rst', 'SECURITY.adoc', 'security.md', '.github/security.md', 'docs/security.md'];
  for (const c of candidates) {
    const abs = path.join(root, c);
    let st;
    try { st = fs.lstatSync(abs); } catch (e) { continue; }
    if (!st.isFile()) continue;
    const text = fs.readFileSync(abs, 'utf8').slice(0, 256 * 1024);
    if (text.trim().length === 0) return result('Security-Policy', 'Medium', 0, `${c} is empty`);
    let score = 6;
    const details = [`found ${c}`];
    if (/[\w.+-]+@[\w-]+\.[\w.-]+|https?:\/\/\S+|security\/advisories|private vulnerability report/i.test(text)) { score += 2; details.push('has a contact (email, URL or advisory link)'); }
    else details.push('no contact email/URL found');
    if (/(vulnerab|disclos|embargo|report(ing)?\s+(a\s+)?(security|issue|bug)|cve|response time|\b\d+\s*(days|business days|hours)\b)/i.test(text)) { score += 2; details.push('describes the disclosure process'); }
    else details.push('no disclosure process text found');
    return result('Security-Policy', 'Medium', score, score === 10 ? 'security policy with contact and disclosure process' : 'security policy incomplete', details);
  }
  return result('Security-Policy', 'Medium', 0, 'security policy file not detected');
}

function checkLicense(root) {
  let names = [];
  try { names = fs.readdirSync(root); } catch (e) { /* ignore */ }
  const lic = names.find(n => /^(licen[cs]e|copying)(\.(md|txt|rst))?$/i.test(n) || /^licen[cs]e-/i.test(n));
  if (!lic) return result('License', 'Low', 0, 'license file not detected');
  return result('License', 'Low', 10, `license file detected (${lic})`);
}

function checkDependencyUpdateTool(root) {
  const files = ['.github/dependabot.yml', '.github/dependabot.yaml', 'renovate.json', 'renovate.json5', '.renovaterc', '.renovaterc.json', '.github/renovate.json', '.github/renovate.json5', '.gitlab/renovate.json'];
  const found = files.filter(f => fs.existsSync(path.join(root, f)));
  if (found.length === 0) return result('Dependency-Update-Tool', 'High', 0, 'no Dependabot or Renovate configuration detected');
  const details = [`found ${found.join(', ')}`];
  const dep = found.find(f => /dependabot/.test(f));
  if (dep) {
    const text = fs.readFileSync(path.join(root, dep), 'utf8');
    if (!/cooldown\s*:/.test(text)) details.push('advice: add a Dependabot `cooldown` so brand-new (possibly malicious) releases are not adopted immediately');
    if (!/package-ecosystem\s*:\s*["']?github-actions/.test(text)) details.push('advice: add the github-actions ecosystem so SHA-pinned actions get updates');
  }
  return result('Dependency-Update-Tool', 'High', 10, 'update tool detected', details);
}

function checkDockerfiles(root, files) {
  const pinned = [];
  const unpinned = [];
  for (const abs of files) {
    const base = path.basename(abs);
    if (!/^(Dockerfile|Containerfile)(\..+)?$|\.dockerfile$/i.test(base)) continue;
    const rel = toPosix(path.relative(root, abs));
    const text = fs.readFileSync(abs, 'utf8').slice(0, 512 * 1024);
    const stages = new Set();
    text.split(/\r?\n/).forEach((line, i) => {
      const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
      if (!m) return;
      const image = m[1];
      if (m[2]) stages.add(m[2].toLowerCase());
      if (image.toLowerCase() === 'scratch' || stages.has(image.toLowerCase()) && !m[2]) return;
      if (/@sha256:[0-9a-f]{64}$/i.test(image)) pinned.push(`${rel}:${i + 1}`);
      else unpinned.push(`${rel}:${i + 1} FROM ${image}`);
    });
  }
  return { pinned, unpinned };
}

function runSelfCheck(dir, options = {}) {
  let root;
  try { root = fs.realpathSync(path.resolve(dir)); } catch (e) { throw new Error(`Cannot resolve directory: ${dir}`); }
  const { files, truncated } = walk(root);

  // Workflows (shared with the scan-time probe).
  const { files: wfFiles } = collectWorkflowFiles(root);
  const wfFindings = [];
  const usesTotals = { pinned: 0, unpinned: [] };
  for (const f of wfFiles) {
    const text = fs.readFileSync(f.abs, 'utf8');
    const res = analyzeWorkflowText(text, f.rel, f.kind, options.workflowPolicy || {});
    wfFindings.push(...res.findings);
    // Count every remote `uses:` for the Pinned-Dependencies ratio (first-party included).
    for (const m of text.matchAll(/^\s*(?:-\s+)?uses:\s*["']?([^\s"'#]+)/gm)) {
      const p = parseUses(m[1]);
      if (p.kind === 'remote') {
        if (p.ref && isFullSha(p.ref)) usesTotals.pinned++;
        else usesTotals.unpinned.push(`${f.rel}: ${m[1]}`);
      }
    }
  }

  const checks = [];

  // Dangerous-Workflow
  const dangerous = wfFindings.filter(f => (f.rule === 'untrusted-checkout' || f.rule === 'template-injection' || f.rule === 'artifact-poisoning') &&
    (f.severity === 'CRITICAL' || f.severity === 'HIGH'));
  checks.push(result('Dangerous-Workflow', 'Critical', dangerous.length === 0 ? 10 : 0,
    dangerous.length === 0 ? 'no dangerous workflow patterns detected' : `${dangerous.length} dangerous pattern(s) detected`,
    dangerous.map(f => `${f.severity} ${f.rule} ${f.file}:${f.line} — ${f.description}`)));

  // Token-Permissions
  const perms = wfFindings.filter(f => f.rule === 'excessive-permissions');
  const permScore = perms.some(f => f.severity === 'HIGH') ? 0 : (perms.length > 0 ? 5 : 10);
  checks.push(result('Token-Permissions', 'High', wfFiles.length === 0 ? 10 : permScore,
    wfFiles.length === 0 ? 'no workflows' : (perms.length === 0 ? 'GITHUB_TOKEN permissions are least-privilege' : `${perms.length} permission issue(s)`),
    perms.map(f => `${f.severity} ${f.file}:${f.line} — ${f.description}`)));

  // Binary-Artifacts
  checks.push(checkBinaryArtifacts(root, files));

  // Dependency-Update-Tool
  checks.push(checkDependencyUpdateTool(root));

  // Pinned-Dependencies: actions + images + Dockerfiles + scripts/installs.
  const docker = checkDockerfiles(root, files);
  const scriptIssues = wfFindings.filter(f => f.rule === 'curl-pipe-shell' || f.rule === 'adhoc-install' || f.rule === 'unpinned-image');
  const totalPinnable = usesTotals.pinned + usesTotals.unpinned.length + docker.pinned.length + docker.unpinned.length;
  const pinnedCount = usesTotals.pinned + docker.pinned.length;
  let pinScore = totalPinnable === 0 ? 10 : Math.floor((10 * pinnedCount) / totalPinnable);
  pinScore = Math.max(0, pinScore - scriptIssues.filter(f => f.severity === 'HIGH').length * 2 - scriptIssues.filter(f => f.severity !== 'HIGH').length);
  checks.push(result('Pinned-Dependencies', 'Medium', pinScore,
    totalPinnable === 0 && scriptIssues.length === 0 ? 'no pinnable dependencies found' : `${pinnedCount}/${totalPinnable} actions/images pinned by digest/SHA; ${scriptIssues.length} unpinned install/script pattern(s)`,
    [...usesTotals.unpinned.map(u => `unpinned action: ${u}`), ...docker.unpinned.map(u => `unpinned image: ${u}`),
      ...scriptIssues.map(f => `${f.rule} ${f.file}:${f.line} — ${f.description}`)]));

  // Security-Policy, License
  checks.push(checkSecurityPolicy(root));
  checks.push(checkLicense(root));

  const notChecked = ['Branch-Protection', 'Code-Review', 'Signed-Releases', 'Webhooks', 'Maintained', 'Contributors']
    .map(name => ({ name, status: 'NOT_CHECKED_OFFLINE', reason: 'requires the GitHub API; verify with OpenSSF Scorecard / Allstar' }));

  let weighted = 0;
  let weights = 0;
  for (const c of checks) { weighted += c.score * RISK_WEIGHT[c.risk]; weights += RISK_WEIGHT[c.risk]; }
  const aggregate = Math.round((weighted / weights) * 10) / 10;

  const BLOCKING = new Set(['Dangerous-Workflow', 'Token-Permissions', 'Binary-Artifacts']);
  const critical = checks.filter(c => BLOCKING.has(c.name) && c.score === 0);
  const weak = checks.filter(c => c.score < 5);
  const exitCode = critical.length > 0 ? 1 : (weak.length > 0 ? 2 : 0);

  return {
    schema: SCHEMA,
    directory: root,
    aggregate_score: aggregate,
    checks,
    not_checked: notChecked,
    workflow_findings: wfFindings,
    walk_truncated: truncated,
    verdict: exitCode === 0 ? 'PASS' : (exitCode === 1 ? 'FAIL' : 'WARN'),
    exit_code: exitCode
  };
}

function formatSelfCheck(report) {
  const lines = [];
  lines.push(`Castle Gate self-check — ${report.directory}`);
  lines.push(`Aggregate score: ${report.aggregate_score}/10  Verdict: ${report.verdict}`);
  lines.push('');
  for (const c of report.checks) {
    lines.push(`${String(c.score).padStart(2)}/10  ${c.name.padEnd(24)} [${c.risk}] ${c.reason}`);
    for (const d of c.details.slice(0, 10)) lines.push(`         - ${d}`);
  }
  lines.push('');
  for (const n of report.not_checked) lines.push(`   --   ${n.name.padEnd(24)} ${n.status} (${n.reason})`);
  if (report.walk_truncated) lines.push(`WARNING: file walk truncated at ${MAX_FILES} files; Binary-Artifacts may be incomplete.`);
  return lines.join('\n');
}

module.exports = { runSelfCheck, formatSelfCheck, SELF_CHECK_SCHEMA: SCHEMA };
