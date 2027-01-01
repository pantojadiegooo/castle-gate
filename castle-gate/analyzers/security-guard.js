/**
 * Castle Security & Quality Gate — Security Guard & Resource Hardener
 * 
 * Protects Castle Gate against adversarial input, symlink jailbreaks, path traversal,
 * ReDoS attacks, memory exhaustion, and runaway scanning loops.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_RESOURCE_LIMITS = Object.freeze({
  MAX_FILE_SIZE_BYTES: 10 * 1024 * 1024,  // 10 MB per file (configurable)
  MAX_TOTAL_FILES: 5000,                  // 5000 files max per scan
  MAX_DIRECTORY_DEPTH: 20,                // 20 directory levels max
  SCANNER_TIMEOUT_MS: 30000,              // 30 seconds max per individual scanner
  GLOBAL_EVALUATION_TIMEOUT_MS: 60000,    // 60 seconds max for full multi-probe evaluation
  MAX_LINE_LENGTH_FOR_REGEX: 20000        // Prevent ReDoS on minified 1MB single-line files
});

/**
 * Validates that a file path resolves strictly within the allowed workspace boundary.
 * Resolves all symbolic links and relative traversal tokens (`..`).
 * 
 * @param {string} workspaceDir Base workspace directory path
 * @param {string} targetPath File or directory path to inspect
 * @returns {Object} { safe: boolean, realPath: string|null, reason: string|null }
 */
function validatePathWithinWorkspace(workspaceDir, targetPath) {
  try {
    const realWorkspace = fs.realpathSync(path.resolve(workspaceDir));
    const resolvedTarget = path.resolve(targetPath);

    // If file doesn't exist yet, check its directory
    let realTarget;
    if (fs.existsSync(resolvedTarget)) {
      realTarget = fs.realpathSync(resolvedTarget);
    } else {
      const parentDir = path.dirname(resolvedTarget);
      if (fs.existsSync(parentDir)) {
        const realParent = fs.realpathSync(parentDir);
        realTarget = path.join(realParent, path.basename(resolvedTarget));
      } else {
        realTarget = resolvedTarget;
      }
    }

    // Normalize separators for cross-platform comparison
    const normWorkspace = realWorkspace.replace(/\\/g, '/').toLowerCase();
    const normTarget = realTarget.replace(/\\/g, '/').toLowerCase();

    // Must be equal to workspace or start with workspace + '/'
    const isContained = normTarget === normWorkspace || normTarget.startsWith(normWorkspace.endsWith('/') ? normWorkspace : normWorkspace + '/');

    if (!isContained) {
      return {
        safe: false,
        realPath: realTarget,
        reason: `Path traversal or symlink escape detected: "${targetPath}" resolves to "${realTarget}" outside workspace "${realWorkspace}"`
      };
    }

    return {
      safe: true,
      realPath: realTarget,
      reason: null
    };
  } catch (err) {
    return {
      safe: false,
      realPath: null,
      reason: `Path resolution failed: ${err.message}`
    };
  }
}

/**
 * Limit types reported by safeDiscoverFiles. Every one of them means the scan did NOT
 * see the whole workspace, so callers must treat the evidence as incomplete (fail closed).
 */
const LIMIT_TYPES = Object.freeze({
  ROOT_UNRESOLVABLE: 'ROOT_UNRESOLVABLE',
  MAX_TOTAL_FILES: 'MAX_TOTAL_FILES',
  MAX_DIRECTORY_DEPTH: 'MAX_DIRECTORY_DEPTH',
  MAX_FILE_SIZE: 'MAX_FILE_SIZE',
  INACCESSIBLE_DIRECTORY: 'INACCESSIBLE_DIRECTORY',
  UNSTATABLE_ENTRY: 'UNSTATABLE_ENTRY',
  SYMLINK_ESCAPE: 'SYMLINK_ESCAPE'
});

/**
 * Traverses directory tree safely enforcing symlink isolation, depth caps, and file count limits.
 *
 * Any limit that prevents a complete traversal is reported in `limits_hit` (structured) and
 * `truncated: true`. Limits never silently drop content: callers decide, and the gate fails closed.
 *
 * @param {string} rootDir 
 * @param {Object} options { ignoredDirs, ignoredExtensions, allowedExtensions, maxFiles, maxDepth }
 * @returns {Object} { files: Array<string>, warnings: Array<string>, limits_hit: Array<Object>, truncated: boolean }
 */
function safeDiscoverFiles(rootDir, options = {}) {
  const limits = { ...DEFAULT_RESOURCE_LIMITS, ...options };
  const maxFiles = options.maxFiles || limits.MAX_TOTAL_FILES;
  const maxDepth = options.maxDepth || limits.MAX_DIRECTORY_DEPTH;
  const ignoredDirs = options.ignoredDirs instanceof Set ? options.ignoredDirs : new Set(options.ignoredDirs || ['node_modules', '.git', '.castle', '.castle-gate', 'dist', 'build']);
  const ignoredExts = options.ignoredExtensions instanceof Set ? options.ignoredExtensions : new Set(options.ignoredExtensions || ['.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.zip', '.tar', '.gz', '.pdf']);
  const allowedExts = options.allowedExtensions ? (options.allowedExtensions instanceof Set ? options.allowedExtensions : new Set(options.allowedExtensions)) : null;

  const files = [];
  const warnings = [];
  const limitsHit = [];
  let fileLimitRecorded = false;

  const hit = (type, limit, at, message) => {
    limitsHit.push({ type, limit, path: at || null });
    warnings.push(message);
  };

  let realWorkspace;
  try {
    realWorkspace = fs.realpathSync(path.resolve(rootDir));
  } catch (err) {
    hit(LIMIT_TYPES.ROOT_UNRESOLVABLE, null, String(rootDir), `Cannot resolve root workspace: ${err.message}`);
    return { files: [], warnings, limits_hit: limitsHit, truncated: true };
  }

  const recordFileLimit = (at) => {
    if (!fileLimitRecorded) {
      fileLimitRecorded = true;
      hit(LIMIT_TYPES.MAX_TOTAL_FILES, maxFiles, at, `Maximum file limit reached (${maxFiles} files). Scan truncated for DoS defense.`);
    }
  };

  const isCandidate = (name) => {
    const ext = path.extname(name).toLowerCase();
    const baseName = name.toLowerCase();
    if (ignoredExts.has(ext)) return false;
    return !allowedExts ||
      allowedExts.has(ext) ||
      allowedExts.has(baseName) ||
      (baseName.startsWith('.env') && allowedExts.has('.env')) ||
      (baseName === '_headers' && (allowedExts.has('_headers') || allowedExts.has('.env') || allowedExts.has('.json')));
  };

  function traverse(currentDir, currentDepth) {
    if (fileLimitRecorded) return;
    if (currentDepth > maxDepth) {
      hit(LIMIT_TYPES.MAX_DIRECTORY_DEPTH, maxDepth, currentDir, `Maximum directory depth reached (${maxDepth} levels) at "${currentDir}". Subtree skipped.`);
      return;
    }

    let entries = [];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch (err) {
      hit(LIMIT_TYPES.INACCESSIBLE_DIRECTORY, null, currentDir, `Inaccessible directory: "${currentDir}" (${err.message})`);
      return;
    }

    // Sort deterministically
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (fileLimitRecorded) return;
      const itemPath = path.join(currentDir, entry.name);

      // Check symlink containment
      if (entry.isSymbolicLink()) {
        const containment = validatePathWithinWorkspace(realWorkspace, itemPath);
        if (!containment.safe) {
          hit(LIMIT_TYPES.SYMLINK_ESCAPE, null, itemPath, `Symlink traversal blocked: "${itemPath}" -> "${containment.realPath}"`);
          continue;
        }
      }

      let stat;
      try {
        stat = fs.statSync(itemPath);
      } catch (err) {
        hit(LIMIT_TYPES.UNSTATABLE_ENTRY, null, itemPath, `Unreadable entry: "${itemPath}" (${err.message})`);
        continue;
      }

      if (stat.isDirectory()) {
        if (!ignoredDirs.has(entry.name)) {
          traverse(itemPath, currentDepth + 1);
        }
      } else if (stat.isFile()) {
        // Filter by extension first: a large ignored asset (video, archive) is not scan content.
        if (!isCandidate(entry.name)) continue;

        if (stat.size > limits.MAX_FILE_SIZE_BYTES) {
          hit(LIMIT_TYPES.MAX_FILE_SIZE, limits.MAX_FILE_SIZE_BYTES, itemPath, `File exceeds maximum size limit (${(stat.size / 1024 / 1024).toFixed(2)} MB > ${(limits.MAX_FILE_SIZE_BYTES / 1024 / 1024)} MB): "${itemPath}". Skipped.`);
          continue;
        }

        if (files.length >= maxFiles) {
          recordFileLimit(itemPath);
          return; // scan is already incomplete; stop walking (DoS defense)
        }
        files.push(itemPath);
      }
    }
  }

  traverse(realWorkspace, 0);

  return {
    files: files.sort(),
    warnings,
    limits_hit: limitsHit,
    truncated: limitsHit.length > 0
  };
}

/**
 * Safely executes a regular expression over text, truncating oversized lines to prevent ReDoS.
 * 
 * @param {RegExp} regex 
 * @param {string} text 
 * @param {number} [maxLineLength=20000] 
 * @returns {boolean}
 */
function safeRegexTest(regex, text, maxLineLength = DEFAULT_RESOURCE_LIMITS.MAX_LINE_LENGTH_FOR_REGEX) {
  if (!text) return false;
  const safeText = text.length > maxLineLength ? text.substring(0, maxLineLength) : text;
  return regex.test(safeText);
}

module.exports = {
  DEFAULT_RESOURCE_LIMITS,
  LIMIT_TYPES,
  validatePathWithinWorkspace,
  safeDiscoverFiles,
  safeRegexTest
};
