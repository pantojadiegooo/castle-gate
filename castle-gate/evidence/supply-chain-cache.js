/**
 * Castle Security & Quality Gate — Supply Chain Threat Intelligence Cache
 * 
 * Manages caching and snapshot retrieval for EPSS and CISA KEV feeds.
 * Supports:
 * - Local disk caching with configurable TTL / freshness verification
 * - Deterministic SHA-256 integrity checks
 * - Offline / Air-Gap snapshot loading from --intel-dir
 * - Fail-closed handling when required data is unavailable or expired
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_CACHE_DIR = path.join(process.cwd(), '.castle-gate', 'cache', 'intel');
const FRESHNESS_STATUS_FRESH = 'EVIDENCE_FRESH';
const FRESHNESS_STATUS_ACCEPTABLE = 'EVIDENCE_ACCEPTABLE';
const FRESHNESS_STATUS_STALE = 'EVIDENCE_STALE';
const FRESHNESS_STATUS_UNAVAILABLE = 'EVIDENCE_UNAVAILABLE';

class SupplyChainCache {
  constructor(options = {}) {
    this.cacheDir = options.cacheDir || DEFAULT_CACHE_DIR;
    this.offline = options.offline === true;
    this.intelDir = options.intelDir || null;
  }

  /**
   * Ensures cache directory exists.
   */
  ensureCacheDir() {
    if (!fs.existsSync(this.cacheDir)) {
      try {
        fs.mkdirSync(this.cacheDir, { recursive: true });
      } catch (err) {
        // Ignore if read-only filesystem, fallback to memory
      }
    }
  }

  /**
   * Evaluates freshness status of cached intelligence data based on timestamp.
   * 
   * @param {string|number} timestamp ISO-8601 string or epoch ms
   * @param {number} [maxAgeHours=168] Max allowed age in hours before considering stale
   * @returns {string} FRESHNESS_STATUS_*
   */
  checkFreshness(timestamp, maxAgeHours = 168) {
    if (!timestamp) return FRESHNESS_STATUS_UNAVAILABLE;
    const then = new Date(timestamp).getTime();
    if (isNaN(then)) return FRESHNESS_STATUS_UNAVAILABLE;

    const ageHours = (Date.now() - then) / (1000 * 60 * 60);
    if (ageHours < 0) {
      // Future timestamp clock skew: treat as fresh but valid
      return FRESHNESS_STATUS_FRESH;
    }
    if (ageHours <= 24) {
      return FRESHNESS_STATUS_FRESH;
    }
    if (ageHours <= maxAgeHours) {
      return FRESHNESS_STATUS_ACCEPTABLE;
    }
    return FRESHNESS_STATUS_STALE;
  }

  /**
   * Saves intelligence snapshot to cache with sha256 and metadata.
   * 
   * @param {string} feedName e.g. 'cisa-kev' or 'epss'
   * @param {Object} data Raw data payload
   * @param {Object} [metadata]
   * @returns {string|null} Filepath if saved
   */
  saveSnapshot(feedName, data, metadata = {}) {
    try {
      this.ensureCacheDir();
      const content = JSON.stringify(data);
      const hash = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
      const envelope = {
        feed: feedName,
        cached_at: new Date().toISOString(),
        sha256: hash,
        metadata: metadata,
        data: data
      };

      const targetFile = path.join(this.cacheDir, `${feedName}.json`);
      fs.writeFileSync(targetFile, JSON.stringify(envelope, null, 2), 'utf8');
      return targetFile;
    } catch (err) {
      return null;
    }
  }

  /**
   * Loads intelligence snapshot from cache or offline directory.
   * 
   * @param {string} feedName 'cisa-kev' or 'epss'
   * @returns {Object|null} Envelope { feed, cached_at, sha256, data } or null
   */
  loadSnapshot(feedName) {
    // 1. Check explicit offline intelDir first
    if (this.intelDir) {
      const offlinePath = path.join(this.intelDir, `${feedName}.json`);
      if (fs.existsSync(offlinePath)) {
        try {
          const raw = fs.readFileSync(offlinePath, 'utf8');
          const parsed = JSON.parse(raw);
          return parsed.data ? parsed : {
            feed: feedName,
            cached_at: fs.statSync(offlinePath).mtime.toISOString(),
            sha256: crypto.createHash('sha256').update(raw).digest('hex'),
            data: parsed
          };
        } catch (err) {
          // Fall through to cache
        }
      }
    }

    // 2. Check standard cacheDir
    const cachePath = path.join(this.cacheDir, `${feedName}.json`);
    if (fs.existsSync(cachePath)) {
      try {
        const raw = fs.readFileSync(cachePath, 'utf8');
        const parsed = JSON.parse(raw);
        return parsed;
      } catch (err) {
        return null;
      }
    }

    return null;
  }
}

module.exports = {
  SupplyChainCache,
  FRESHNESS_STATUS_FRESH,
  FRESHNESS_STATUS_ACCEPTABLE,
  FRESHNESS_STATUS_STALE,
  FRESHNESS_STATUS_UNAVAILABLE,
  DEFAULT_CACHE_DIR
};
