/**
 * Castle Security & Quality Gate — CISA KEV (Known Exploited Vulnerabilities) Adapter
 * 
 * Ingests and queries the CISA Known Exploited Vulnerabilities catalog:
 * https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
 * 
 * Invariant: Active exploitation in the wild represents ground truth.
 * Supports offline snapshots via SupplyChainCache and strict fail-closed parsing.
 */

'use strict';

const fs = require('fs');
const https = require('https');
const http = require('http');
const {
  BaseEvidenceAdapter,
  ADAPTER_STATUS_PASS,
  ADAPTER_STATUS_FAIL,
  ADAPTER_STATUS_INCONCLUSIVE
} = require('./base-adapter');
const { SupplyChainCache } = require('../supply-chain-cache');

const DEFAULT_CISA_KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

class CisaKevAdapter extends BaseEvidenceAdapter {
  constructor(options = {}) {
    super('CisaKevAdapter', 'CISA_KEV', '1.0.0');
    this.cache = new SupplyChainCache(options);
    this.catalogUrl = options.catalogUrl || DEFAULT_CISA_KEV_URL;
    this.timeoutMs = options.timeoutMs || 5000;
    this.vulnerabilitiesMap = new Map(); // CVE -> metadata
    this.catalogMetadata = null;
    this.loaded = false;
  }

  /**
   * Fetches CISA KEV catalog via HTTPS with timeout.
   */
  fetchCatalogRemote() {
    return new Promise((resolve, reject) => {
      const url = new URL(this.catalogUrl);
      const client = url.protocol === 'https:' ? https : http;

      const req = client.get(url, {
        headers: { 'User-Agent': 'CastleGate-SupplyChain/1.0.0' },
        timeout: this.timeoutMs
      }, (res) => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`CISA KEV request returned HTTP ${res.statusCode} ${res.statusMessage || ''}`));
        }
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(body);
            resolve(parsed);
          } catch (err) {
            reject(new Error(`Malformed JSON in CISA KEV feed: ${err.message}`));
          }
        });
      });

      req.on('timeout', () => {
        req.destroy();
        reject(new Error(`CISA KEV request timed out after ${this.timeoutMs}ms`));
      });

      req.on('error', (err) => {
        reject(new Error(`CISA KEV network error: ${err.message}`));
      });
    });
  }

  /**
   * Initializes and populates the KEV catalog from cache, offline dir, or network.
   * 
   * @param {Object} [options]
   * @returns {Promise<boolean>}
   */
  async initialize(options = {}) {
    if (this.loaded && !options.forceReload) {
      return true;
    }

    // 1. Try loading from cache / offline snapshot
    const cached = this.cache.loadSnapshot('cisa-kev');
    if (cached && cached.data) {
      this.populateFromCatalog(cached.data, cached.cached_at);
      if (this.cache.offline || options.offline) {
        return true;
      }
      // If fresh enough (<24h), avoid re-fetching
      const freshness = this.cache.checkFreshness(cached.cached_at, 24);
      if (freshness === 'EVIDENCE_FRESH') {
        return true;
      }
    }

    // If offline mode is mandated, do not hit network
    if (this.cache.offline || options.offline) {
      if (this.vulnerabilitiesMap.size > 0) return true;
      throw new Error('[CisaKevAdapter] Offline mode specified but no local CISA KEV snapshot is available (Fail-Closed).');
    }

    // 2. Fetch from remote
    try {
      const data = await this.fetchCatalogRemote();
      this.populateFromCatalog(data, new Date().toISOString());
      this.cache.saveSnapshot('cisa-kev', data, { source: this.catalogUrl });
      return true;
    } catch (err) {
      // Fallback to existing cached data if available
      if (this.vulnerabilitiesMap.size > 0) {
        return true;
      }
      throw err;
    }
  }

  /**
   * Populates internal in-memory index from catalog object.
   */
  populateFromCatalog(catalog, timestamp) {
    this.vulnerabilitiesMap.clear();
    if (!catalog || !Array.isArray(catalog.vulnerabilities)) {
      throw new Error('[CisaKevAdapter] Invalid CISA KEV catalog format: missing vulnerabilities array.');
    }

    this.catalogMetadata = {
      title: catalog.title || 'CISA Known Exploited Vulnerabilities',
      catalogVersion: catalog.catalogVersion || 'unknown',
      dateReleased: catalog.dateReleased || timestamp || new Date().toISOString(),
      count: catalog.count || catalog.vulnerabilities.length,
      loaded_at: timestamp || new Date().toISOString()
    };

    for (const v of catalog.vulnerabilities) {
      if (!v.cveID) continue;
      this.vulnerabilitiesMap.set(v.cveID.toUpperCase().trim(), {
        cveID: v.cveID.toUpperCase().trim(),
        vendorProject: v.vendorProject || '',
        product: v.product || '',
        vulnerabilityName: v.vulnerabilityName || '',
        dateAdded: v.dateAdded || '',
        shortDescription: v.shortDescription || '',
        requiredAction: v.requiredAction || '',
        dueDate: v.dueDate || '',
        notes: v.notes || ''
      });
    }
    this.loaded = true;
  }

  /**
   * Look up a single CVE in KEV.
   * 
   * @param {string} cveId e.g. "CVE-2023-38606"
   * @returns {Object} { in_kev: boolean, details?: Object }
   */
  lookup(cveId) {
    if (!cveId || typeof cveId !== 'string') {
      return { in_kev: false };
    }
    const cleanId = cveId.toUpperCase().trim();
    const match = this.vulnerabilitiesMap.get(cleanId);
    if (match) {
      return {
        in_kev: true,
        cve_id: match.cveID,
        date_added: match.dateAdded,
        due_date: match.dueDate,
        vendor: match.vendorProject,
        product: match.product,
        required_action: match.requiredAction,
        notes: match.notes
      };
    }
    return { in_kev: false, cve_id: cleanId };
  }

  /**
   * Evaluates a list of CVE IDs against KEV catalog.
   * 
   * @param {Array<string>} cveList 
   * @returns {Array<Object>} List of matched KEV entries
   */
  findMatches(cveList = []) {
    const matches = [];
    for (const cve of cveList) {
      const res = this.lookup(cve);
      if (res.in_kev) {
        matches.push(res);
      }
    }
    return matches;
  }

  /**
   * Parses and normalizes input finding objects by checking against KEV.
   * 
   * @param {Array<Object>|Object} rawFindings Vulnerabilities from SCA adapters
   * @param {Object} [options]
   * @returns {Object} Standardized adapter output
   */
  parse(rawFindings, options = {}) {
    const findingsList = Array.isArray(rawFindings) ? rawFindings : (rawFindings.findings || []);
    const rawHash = this.hashRawData(findingsList);
    const kevFindings = [];

    for (const f of findingsList) {
      const details = f.details || {};
      const cveAliases = new Set();
      if (f.rule_id && f.rule_id.startsWith('CVE-')) cveAliases.add(f.rule_id);
      if (details.id && details.id.startsWith('CVE-')) cveAliases.add(details.id);
      if (Array.isArray(details.aliases)) {
        for (const a of details.aliases) {
          if (typeof a === 'string' && a.startsWith('CVE-')) cveAliases.add(a);
        }
      }

      for (const cve of cveAliases) {
        const kevInfo = this.lookup(cve);
        if (kevInfo.in_kev) {
          kevFindings.push(this.createNormalizedFinding({
            ruleId: `CISA-KEV-${kevInfo.cve_id}`,
            severity: 'CRITICAL',
            controlId: 'MNT-02.2',
            file: f.file || 'package-lock.json',
            line: f.line || 1,
            column: f.column || 1,
            message: `[CISA KEV ACTIVE EXPLOITATION] ${kevInfo.cve_id} is known to be actively exploited in the wild. Required Action: ${kevInfo.required_action}`,
            details: {
              ...details,
              cisa_kev: kevInfo
            }
          }));
        }
      }
    }

    const hasKev = kevFindings.length > 0;
    return {
      adapter_status: hasKev ? ADAPTER_STATUS_FAIL : ADAPTER_STATUS_PASS,
      source_tool: this.sourceTool,
      raw_payload_sha256: rawHash,
      catalog_metadata: this.catalogMetadata,
      kev_active_count: kevFindings.length,
      findings: kevFindings
    };
  }
}

module.exports = {
  CisaKevAdapter,
  DEFAULT_CISA_KEV_URL
};
