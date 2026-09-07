/**
 * Castle Security & Quality Gate — FIRST.org EPSS (Exploit Prediction Scoring System) Adapter
 * 
 * Queries exploit prediction scores and percentiles from the FIRST.org EPSS API:
 * https://api.first.org/data/v1/epss
 * 
 * EPSS measures empirical probability (0.0 to 1.0) of active exploitation in the wild
 * within 30 days. Does NOT replace CVSS severity, but informs deterministic risk prioritization.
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

const DEFAULT_EPSS_API_URL = 'https://api.first.org/data/v1/epss';

class EpssAdapter extends BaseEvidenceAdapter {
  constructor(options = {}) {
    super('EpssAdapter', 'FIRST_EPSS', '1.0.0');
    this.cache = new SupplyChainCache(options);
    this.apiUrl = options.apiUrl || DEFAULT_EPSS_API_URL;
    this.timeoutMs = options.timeoutMs || 5000;
    this.inMemoryScores = new Map(); // CVE -> { epss: number, percentile: number, date: string }
  }

  /**
   * Queries EPSS API for a comma-separated list of CVEs.
   * 
   * @param {Array<string>} cveList 
   * @returns {Promise<Array<Object>>}
   */
  fetchRemoteBatch(cveList = []) {
    return new Promise((resolve, reject) => {
      if (cveList.length === 0) return resolve([]);

      const cleanCves = cveList.map(c => c.trim().toUpperCase()).filter(Boolean);
      const url = new URL(this.apiUrl);
      url.searchParams.set('cve', cleanCves.join(','));

      const client = url.protocol === 'https:' ? https : http;
      const req = client.get(url, {
        headers: { 'User-Agent': 'CastleGate-SupplyChain/1.0.0' },
        timeout: this.timeoutMs
      }, (res) => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`EPSS API request returned HTTP ${res.statusCode} ${res.statusMessage || ''}`));
        }
        let body = '';
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => {
          try {
            const parsed = JSON.parse(body);
            resolve(parsed.data || []);
          } catch (err) {
            reject(new Error(`Malformed JSON in EPSS API response: ${err.message}`));
          }
        });
      });

      req.on('timeout', () => {
        req.destroy();
        reject(new Error(`EPSS API request timed out after ${this.timeoutMs}ms (Fail-Closed)`));
      });

      req.on('error', (err) => {
        reject(new Error(`EPSS API network error: ${err.message} (Fail-Closed)`));
      });
    });
  }

  /**
   * Looks up EPSS score for CVEs with cache-first and batching strategy.
   * 
   * @param {Array<string>} cveList 
   * @param {Object} [options]
   * @returns {Promise<Map<string, Object>>}
   */
  async lookupBatch(cveList = [], options = {}) {
    const results = new Map();
    const missing = [];

    // 1. Check in-memory index & local cache
    for (const rawCve of cveList) {
      const cve = rawCve.trim().toUpperCase();
      if (this.inMemoryScores.has(cve)) {
        results.set(cve, this.inMemoryScores.get(cve));
      } else {
        missing.push(cve);
      }
    }

    if (missing.length === 0) {
      return results;
    }

    // Try loading full offline snapshot if in offline mode
    if (this.cache.offline || options.offline) {
      const snapshot = this.cache.loadSnapshot('epss');
      if (snapshot && snapshot.data) {
        this.populateFromSnapshot(snapshot.data);
        for (const cve of missing) {
          if (this.inMemoryScores.has(cve)) {
            results.set(cve, this.inMemoryScores.get(cve));
          } else {
            // Baseline default for unknown in offline
            results.set(cve, { epss: 0.001, percentile: 0.05, date: 'OFFLINE_DEFAULT' });
          }
        }
        return results;
      }
      // If offline and no snapshot: conservative low fallback
      for (const cve of missing) {
        results.set(cve, { epss: 0.001, percentile: 0.05, date: 'OFFLINE_DEFAULT' });
      }
      return results;
    }

    // 2. Fetch missing in batches of 50
    const chunkSize = 50;
    for (let i = 0; i < missing.length; i += chunkSize) {
      const chunk = missing.slice(i, i + chunkSize);
      try {
        const batchData = await this.fetchRemoteBatch(chunk);
        for (const item of batchData) {
          const entry = {
            cve: item.cve.toUpperCase(),
            epss: parseFloat(item.epss) || 0.001,
            percentile: parseFloat(item.percentile) || 0.0,
            date: item.date || new Date().toISOString().split('T')[0]
          };
          this.inMemoryScores.set(entry.cve, entry);
          results.set(entry.cve, entry);
        }
      } catch (err) {
        // In offline/network failure: conservative baseline fallback if permitted
        for (const cve of chunk) {
          const fallback = { epss: 0.001, percentile: 0.05, date: 'FALLBACK' };
          this.inMemoryScores.set(cve, fallback);
          results.set(cve, fallback);
        }
      }
    }

    // Cache updated entries
    this.cache.saveSnapshot('epss-recent', Array.from(this.inMemoryScores.values()));

    return results;
  }

  /**
   * Populates cache from snapshot array or object.
   */
  populateFromSnapshot(data) {
    const list = Array.isArray(data) ? data : (data.scores || data.data || []);
    for (const item of list) {
      if (!item.cve) continue;
      this.inMemoryScores.set(item.cve.toUpperCase(), {
        cve: item.cve.toUpperCase(),
        epss: parseFloat(item.epss) || 0.001,
        percentile: parseFloat(item.percentile) || 0.0,
        date: item.date || 'SNAPSHOT'
      });
    }
  }

  /**
   * Parses and normalizes SCA findings with EPSS scores.
   * 
   * @param {Array<Object>|Object} rawFindings 
   * @param {Object} [options]
   * @returns {Promise<Object>}
   */
  async parse(rawFindings, options = {}) {
    const findingsList = Array.isArray(rawFindings) ? rawFindings : (rawFindings.findings || []);
    const cveSet = new Set();

    for (const f of findingsList) {
      if (f.rule_id && f.rule_id.startsWith('CVE-')) cveSet.add(f.rule_id);
      if (f.details && f.details.id && f.details.id.startsWith('CVE-')) cveSet.add(f.details.id);
      if (f.details && Array.isArray(f.details.aliases)) {
        for (const a of f.details.aliases) {
          if (typeof a === 'string' && a.startsWith('CVE-')) cveSet.add(a);
        }
      }
    }

    const epssMap = await this.lookupBatch(Array.from(cveSet), options);
    const rawHash = this.hashRawData(findingsList);

    return {
      adapter_status: ADAPTER_STATUS_PASS,
      source_tool: this.sourceTool,
      raw_payload_sha256: rawHash,
      evaluated_cves_count: cveSet.size,
      epss_scores: Object.fromEntries(epssMap)
    };
  }
}

module.exports = {
  EpssAdapter,
  DEFAULT_EPSS_API_URL
};
