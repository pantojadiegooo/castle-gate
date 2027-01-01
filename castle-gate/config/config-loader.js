/**
 * Castle Security & Quality Gate — Configuration Loader
 *
 * Trust model (fail closed):
 * 1. Explicit --config <path> comes from the operator and is trusted, but it must be JSON.
 *    JavaScript configs (.js/.cjs/.mjs/.ts) are rejected: configuration is data, never code.
 * 2. Without --config, ONLY the scanned target directory is searched for
 *    .castlegaterc.json / .castlegaterc (JSON). The current working directory is never searched
 *    (unless it is the target itself). castle-gate.config.js is NEVER require()d: the scanner
 *    holds signing keys and must not execute code from the repository it evaluates.
 * 3. A target-repository config is untrusted: it may only TIGHTEN. It cannot add
 *    ignored_directories, choose output_directory (ledger/certificate location), disable
 *    probes, change file-size limits or relax anything. Disallowed keys are dropped and reported.
 * 4. A malformed auto-discovered config is a hard error (never silently replaced by defaults).
 * 5. required_routes (pages the rendered build must contain) is set by the operator config. A
 *    target-repository config may only ADD routes: its list is unioned with the operator list,
 *    so it can never remove one. Invalid route entries are a hard error in the operator config;
 *    from the target they are dropped and reported.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { validateRequiredRoutes, unionRoutes } = require('../analyzers/rendered-pages');

const VALID_LEVELS = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6'];

const DEFAULT_CONFIG = Object.freeze({
  project_name: null,
  default_level: 'C1',
  default_environment: 'production',
  output_directory: './.castle',
  ignored_directories: Object.freeze([
    'node_modules',
    '.git',
    'dist',
    'build',
    'coverage',
    '.castle',
    '.castle-gate',
    '.castle-remediation'
  ]),
  max_file_size_bytes: 5 * 1024 * 1024, // 5 MB
  probes: Object.freeze({
    security: Object.freeze({ enabled: true }),
    dom_semantics: Object.freeze({ enabled: true }),
    maintainability: Object.freeze({ enabled: true })
  }),
  generate_html_report: true,
  generate_json_artifacts: true
});

const AUTO_DISCOVERY_CANDIDATES = ['.castlegaterc.json', '.castlegaterc'];
const NEVER_EXECUTED_CANDIDATES = ['castle-gate.config.js', 'castle-gate.config.cjs', 'castle-gate.config.mjs'];
const CODE_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.ts', '.cts', '.mts', '.jsx', '.tsx']);

function cloneDefaults() {
  return JSON.parse(JSON.stringify(DEFAULT_CONFIG));
}

function parseJsonConfig(filePath, label) {
  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read configuration file (${label}): ${err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Failed to parse configuration file (${label}): ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Configuration file (${label}) must contain a JSON object.`);
  }
  return parsed;
}

function levelIndex(level) {
  return VALID_LEVELS.indexOf(level);
}

function isPercent(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 100;
}

function isPositiveInt(v) {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1;
}

function isInside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Keeps only the parts of an untrusted (target-repository) config that make the gate stricter.
 * Threshold keys (min_coverage, max_duplication...) are accepted as data because the policy
 * resolver merges them tighten-only on top of the ratified matrix.
 */
function sanitizeTargetConfig(loaded, targetDir, sourceLabel) {
  const accepted = {};
  const dropped = [];
  const drop = (key, reason) => dropped.push({ key, reason });

  for (const [key, value] of Object.entries(loaded)) {
    switch (key) {
      case 'project_name':
      case 'default_environment':
        if (typeof value === 'string' && value.length > 0 && value.length <= 200) accepted[key] = value;
        else drop(key, 'must be a non-empty string (<= 200 chars)');
        break;
      case 'default_level':
        if (!VALID_LEVELS.includes(value)) {
          throw new Error(`Invalid default_level "${value}" in ${sourceLabel}. Valid levels: ${VALID_LEVELS.join(', ')}`);
        }
        if (levelIndex(value) >= levelIndex(DEFAULT_CONFIG.default_level)) accepted[key] = value;
        else drop(key, 'may not lower the gate level');
        break;
      case 'require_coverage':
        if (value === true) accepted[key] = true;
        else drop(key, 'may only be set to true');
        break;
      case 'min_coverage':
      case 'min_branch_coverage':
      case 'max_duplication':
        if (isPercent(value)) accepted[key] = value;
        else drop(key, 'must be a number between 0 and 100');
        break;
      case 'max_complexity':
        if (isPositiveInt(value)) accepted[key] = value;
        else drop(key, 'must be a positive integer');
        break;
      case 'coverage_path': {
        if (typeof value !== 'string' || value.length === 0) { drop(key, 'must be a path string'); break; }
        const root = path.resolve(targetDir);
        const resolved = path.resolve(root, value);
        if (isInside(root, resolved)) accepted[key] = resolved;
        else drop(key, 'must stay inside the scanned target');
        break;
      }
      case 'probes': {
        // Probes can be (re-)enabled, never disabled; defaults already enable all of them.
        if (value && typeof value === 'object' && !Array.isArray(value)) {
          for (const [probeName, probeCfg] of Object.entries(value)) {
            if (!probeCfg || probeCfg.enabled !== true) drop(`probes.${probeName}`, 'probes cannot be disabled by the scanned repository');
          }
        } else {
          drop(key, 'must be an object');
        }
        break;
      }
      case 'required_routes': {
        // Tighten-only: routes are unioned with the operator baseline, never replace it.
        try {
          const list = validateRequiredRoutes(value, 'required_routes');
          if (list.length > 0) accepted[key] = list;
        } catch (err) {
          drop(key, err.message);
        }
        break;
      }
      case 'generate_html_report':
      case 'generate_json_artifacts':
        if (value === true) accepted[key] = true;
        else drop(key, 'artifact generation cannot be disabled by the scanned repository');
        break;
      case 'ignored_directories':
        drop(key, 'the scanned repository may not exclude directories from the scan');
        break;
      case 'output_directory':
        drop(key, 'the scanned repository may not choose the output/ledger location');
        break;
      case 'max_file_size_bytes':
        drop(key, 'the scanned repository may not change scan size limits');
        break;
      default:
        drop(key, 'unknown or operator-only setting');
    }
  }
  return { accepted, dropped };
}

/**
 * Loads configuration for a given project directory
 * @param {string} targetDir Target directory to scan
 * @param {string} [explicitConfigPath] Optional explicit (operator-supplied) JSON config path
 * @returns {Object} Merged configuration object (with `_config_source` metadata)
 */
/**
 * With an operator --config, the target-repository config is not used for anything except routes
 * it ADDS to required_routes (tighten-only). Anything unreadable here is ignored with a warning:
 * the operator list already stands on its own and the target can only ever add to it.
 */
function readTargetAddedRoutes(targetDir, warnings) {
  const root = path.resolve(targetDir);
  for (const candidate of AUTO_DISCOVERY_CANDIDATES) {
    const fullPath = path.join(root, candidate);
    let stat;
    try { stat = fs.lstatSync(fullPath); } catch (e) { continue; }
    if (!stat.isFile()) { warnings.push(`${candidate} in the scanned target is not a regular file; its required_routes were ignored.`); return []; }
    let loaded;
    try { loaded = parseJsonConfig(fullPath, `${candidate} in scanned target`); } catch (err) {
      warnings.push(`${err.message}; required_routes from the scanned target were ignored (the operator --config applies).`);
      return [];
    }
    if (loaded.required_routes === undefined) return [];
    try {
      return validateRequiredRoutes(loaded.required_routes, `required_routes in ${candidate}`);
    } catch (err) {
      warnings.push(`Ignored "required_routes" from ${candidate} in scanned target: ${err.message}`);
      return [];
    }
  }
  return [];
}

function loadCastleGateConfig(targetDir, explicitConfigPath = null) {
  const defaults = cloneDefaults();

  if (explicitConfigPath) {
    const resolvedPath = path.resolve(explicitConfigPath);
    const ext = path.extname(resolvedPath).toLowerCase();
    if (CODE_EXTENSIONS.has(ext)) {
      throw new Error(`Executable configuration is not supported (${explicitConfigPath}). Castle Gate only accepts JSON configuration files.`);
    }
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`Specified configuration file does not exist: ${explicitConfigPath}`);
    }
    const loadedConfig = parseJsonConfig(resolvedPath, explicitConfigPath);
    if (loadedConfig.default_level !== undefined && !VALID_LEVELS.includes(loadedConfig.default_level)) {
      throw new Error(`Invalid default_level "${loadedConfig.default_level}" in ${explicitConfigPath}. Valid levels: ${VALID_LEVELS.join(', ')}`);
    }
    if (loadedConfig.ignored_directories !== undefined && !Array.isArray(loadedConfig.ignored_directories)) {
      throw new Error(`"ignored_directories" in ${explicitConfigPath} must be an array.`);
    }
    let operatorRoutes;
    if (loadedConfig.required_routes !== undefined) {
      operatorRoutes = validateRequiredRoutes(loadedConfig.required_routes, `"required_routes" in ${explicitConfigPath}`);
    }
    // The scanned target may only ADD required routes on top of the operator list.
    const explicitWarnings = [];
    const targetRoutes = readTargetAddedRoutes(targetDir, explicitWarnings);
    const requiredRoutes = (operatorRoutes || targetRoutes.length) ? unionRoutes(operatorRoutes || [], targetRoutes) : undefined;

    return {
      ...defaults,
      ...loadedConfig,
      probes: {
        ...defaults.probes,
        ...(loadedConfig.probes || {})
      },
      ignored_directories: Array.from(new Set([
        ...defaults.ignored_directories,
        ...(loadedConfig.ignored_directories || [])
      ])),
      required_routes: requiredRoutes,
      _config_source: { type: 'explicit', trusted: true, path: resolvedPath, dropped_keys: [], warnings: explicitWarnings }
    };
  }

  // Auto-discovery: the scanned target only. Never the cwd, never code.
  const root = path.resolve(targetDir);
  const warnings = [];
  for (const candidate of NEVER_EXECUTED_CANDIDATES) {
    if (fs.existsSync(path.join(root, candidate))) {
      warnings.push(`${candidate} found in the scanned target and ignored: JavaScript configuration is never executed. Use .castlegaterc.json.`);
    }
  }

  for (const candidate of AUTO_DISCOVERY_CANDIDATES) {
    const fullPath = path.join(root, candidate);
    let stat;
    try { stat = fs.lstatSync(fullPath); } catch (e) { continue; }
    if (!stat.isFile()) {
      throw new Error(`Auto-discovered configuration ${candidate} in the scanned target is not a regular file.`);
    }
    const label = `${candidate} in scanned target`;
    const loaded = parseJsonConfig(fullPath, label); // malformed => hard error
    const { accepted, dropped } = sanitizeTargetConfig(loaded, root, label);
    for (const d of dropped) warnings.push(`Ignored "${d.key}" from ${label}: ${d.reason}.`);
    return {
      ...defaults,
      ...accepted,
      probes: defaults.probes,
      ignored_directories: defaults.ignored_directories.slice(),
      output_directory: defaults.output_directory,
      max_file_size_bytes: defaults.max_file_size_bytes,
      _config_source: { type: 'target-repository', trusted: false, path: fullPath, dropped_keys: dropped.map(d => d.key), warnings }
    };
  }

  return {
    ...defaults,
    ignored_directories: defaults.ignored_directories.slice(),
    _config_source: { type: 'defaults', trusted: true, path: null, dropped_keys: [], warnings }
  };
}

module.exports = {
  DEFAULT_CONFIG,
  loadCastleGateConfig,
  sanitizeTargetConfig
};
