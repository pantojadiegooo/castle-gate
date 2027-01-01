/**
 * Castle Security & Quality Gate — Git Metadata & Tree Hash Resolver
 * 
 * Safely extracts deterministic repository identity, commit SHA, and tree hash.
 * Provides fallback to deterministic directory tree hashing when git CLI is unavailable.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync, execFileSync } = require('child_process');

/**
 * Computes a deterministic tree hash over a directory's contents (excluding ignored dirs).
 * 
 * @param {string} dirPath 
 * @param {Set<string>} [ignoredDirs] 
 * @returns {string} SHA-256 tree hash
 */
function computeDirectoryTreeHash(dirPath, ignoredDirs = new Set(['node_modules', '.git', '.castle', 'dist', 'build'])) {
  const fileEntries = [];

  function traverse(current) {
    let items;
    try {
      items = fs.readdirSync(current, { withFileTypes: true });
    } catch (e) {
      return;
    }

    // Sort entries alphabetically for determinism
    items.sort((a, b) => a.name.localeCompare(b.name));

    for (const item of items) {
      const fullPath = path.join(current, item.name);
      if (item.isDirectory()) {
        if (!ignoredDirs.has(item.name)) {
          traverse(fullPath);
        }
      } else if (item.isFile()) {
        try {
          const content = fs.readFileSync(fullPath);
          const relPath = path.relative(dirPath, fullPath).replace(/\\/g, '/');
          const fileSha = crypto.createHash('sha256').update(content).digest('hex');
          fileEntries.push(`${relPath}:${fileSha}`);
        } catch (e) {}
      }
    }
  }

  if (fs.existsSync(dirPath)) {
    traverse(dirPath);
  }

  const manifest = fileEntries.join('\n');
  return crypto.createHash('sha256').update(manifest, 'utf8').digest('hex');
}

/**
 * Resolves repository identity, commit SHA, and tree hash from working directory.
 * 
 * @param {string} targetDir 
 * @param {Object} [overrides] Explicit commit_sha, repo_url overrides
 * @returns {Object} Git provenance metadata
 */
function resolveGitProvenance(targetDir, overrides = {}) {
  let commitSha = (overrides.commit_sha && overrides.commit_sha !== 'unspecified_sha' && overrides.commit_sha !== 'UNSPECIFIED_COMMIT') ? overrides.commit_sha : null;
  let treeHash = overrides.git_tree_hash || null;
  let repoUrl = overrides.repository_url || null;
  let branch = null;
  let isDirty = false;

  const resolvedDir = path.resolve(targetDir || '.');

  // Try extracting via git CLI if available
  try {
    if (!commitSha) {
      commitSha = execSync('git rev-parse HEAD', { cwd: resolvedDir, stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 })
        .toString()
        .trim();
    }

    if (!treeHash) {
      treeHash = execSync('git rev-parse HEAD^{tree}', { cwd: resolvedDir, stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 })
        .toString()
        .trim();
    }

    if (!repoUrl) {
      try {
        repoUrl = execSync('git config --get remote.origin.url', { cwd: resolvedDir, stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 })
          .toString()
          .trim();
      } catch (e) {}
    }

    try {
      branch = execSync('git rev-parse --abbrev-ref HEAD', { cwd: resolvedDir, stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 })
        .toString()
        .trim();
      const statusOutput = execSync('git status --porcelain', { cwd: resolvedDir, stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 })
        .toString()
        .trim();
      isDirty = statusOutput.length > 0;
    } catch (e) {}
  } catch (e) {
    // Git command failed or not a git repository
  }

  // Fallback: Compute deterministic tree hash from filesystem
  if (!treeHash) {
    treeHash = computeDirectoryTreeHash(resolvedDir);
  }

  if (!commitSha) {
    commitSha = `LOCAL-TREE-${treeHash.substring(0, 16)}`;
  }

  if (!repoUrl) {
    repoUrl = `local://${path.basename(resolvedDir)}`;
  }

  return {
    repository_url: repoUrl,
    repository_name: path.basename(resolvedDir),
    commit_sha: commitSha,
    git_tree_hash: treeHash,
    branch: branch || 'unknown',
    is_dirty: isDirty
  };
}

/**
 * Returns the nearest directory at or above `dir` that contains a `.git` entry, or null.
 */
function findGitRoot(dir) {
  let current = path.resolve(dir || '.');
  for (;;) {
    if (fs.existsSync(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

const FULL_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * Verifies that an operator-claimed commit is exactly the HEAD of the scanned directory.
 * Never "fixes" the claim: a scan may only be bound to the commit it actually scanned.
 *
 * @param {string} targetDir
 * @param {string} expectedCommit full 40/64-hex SHA
 * @returns {{status: 'MATCH'|'MISMATCH'|'NOT_A_GIT_REPOSITORY'|'INVALID_COMMIT_FORMAT'|'GIT_ERROR',
 *            expected: string, head: string|null, git_root: string|null, error?: string}}
 */
function verifyCommitAgainstHead(targetDir, expectedCommit) {
  const expected = String(expectedCommit === undefined || expectedCommit === null ? '' : expectedCommit).trim();
  const resolvedDir = path.resolve(targetDir || '.');
  const gitRoot = findGitRoot(resolvedDir);
  if (!gitRoot) {
    return { status: 'NOT_A_GIT_REPOSITORY', expected, head: null, git_root: null };
  }

  let head;
  try {
    head = execFileSync('git', ['rev-parse', '--verify', 'HEAD^{commit}'], {
      cwd: resolvedDir,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5000
    }).toString().trim().toLowerCase();
  } catch (e) {
    const detail = ((e && e.stderr && e.stderr.toString()) || (e && e.message) || String(e)).trim();
    return { status: 'GIT_ERROR', expected, head: null, git_root: gitRoot, error: detail.slice(0, 300) || 'git rev-parse HEAD failed' };
  }
  if (!FULL_SHA_RE.test(head)) {
    return { status: 'GIT_ERROR', expected, head: null, git_root: gitRoot, error: `unexpected HEAD value "${head.slice(0, 80)}"` };
  }
  if (!FULL_SHA_RE.test(expected.toLowerCase())) {
    return { status: 'INVALID_COMMIT_FORMAT', expected, head, git_root: gitRoot };
  }
  if (expected.toLowerCase() !== head) {
    return { status: 'MISMATCH', expected, head, git_root: gitRoot };
  }
  return { status: 'MATCH', expected, head, git_root: gitRoot };
}

module.exports = {
  computeDirectoryTreeHash,
  resolveGitProvenance,
  verifyCommitAgainstHead,
  findGitRoot
};
