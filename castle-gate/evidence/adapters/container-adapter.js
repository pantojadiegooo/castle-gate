/**
 * Castle Security & Quality Gate — Container & Image Security Adapter
 * 
 * Analyzes container images and Dockerfiles for:
 * - Immutable digest pinning (@sha256:...)
 * - Non-root execution enforcement (USER directive)
 * - Secrets in ENV / ARG directives
 * - Ingestion of structured container vulnerability reports (Trivy, Grype, CycloneDX)
 * 
 * Enforces Single Policy Authority: scanner produces findings, GateDecisionEngine decides release.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const {
  BaseEvidenceAdapter,
  ADAPTER_STATUS_PASS,
  ADAPTER_STATUS_FAIL,
  ADAPTER_STATUS_INCONCLUSIVE
} = require('./base-adapter');
const { calculateRiskPriority } = require('../risk-priority-calculator');

class ContainerAdapter extends BaseEvidenceAdapter {
  constructor(options = {}) {
    super('ContainerAdapter', 'CASTLE_CONTAINER_SCANNER', '1.0.0');
    this.options = options;
  }

  /**
   * Validates container image reference for immutable digest pinning.
   * 
   * @param {string} imageRef e.g. "node:20-alpine" vs "node@sha256:abc..."
   * @returns {Object} { pinned: boolean, digest?: string, tag?: string }
   */
  validateImageReference(imageRef) {
    if (!imageRef || typeof imageRef !== 'string') {
      return { pinned: false, error: 'Empty or invalid image reference' };
    }

    const shaMatch = imageRef.match(/@sha256:([a-f0-9]{64})/i);
    if (shaMatch) {
      return { pinned: true, digest: `sha256:${shaMatch[1]}` };
    }

    // Check if tag is mutable
    return {
      pinned: false,
      tag: imageRef.split(':')[1] || 'latest',
      warning: 'Image reference uses mutable tag instead of immutable @sha256 digest.'
    };
  }

  /**
   * Analyzes a Dockerfile string or file content for container hygiene.
   * 
   * @param {string} dockerfileContent 
   * @param {string} [filename='Dockerfile']
   * @returns {Array<Object>} List of normalized findings
   */
  analyzeDockerfile(dockerfileContent, filename = 'Dockerfile') {
    const findings = [];
    if (!dockerfileContent || typeof dockerfileContent !== 'string') {
      return findings;
    }

    const lines = dockerfileContent.split(/\r?\n/);
    let hasUser = false;
    let currentUser = 'root';

    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const rawLine = lines[i].trim();
      if (rawLine.startsWith('#') || rawLine === '') continue;

      // 1. FROM image digest check
      const fromMatch = rawLine.match(/^FROM\s+(?:--platform=\S+\s+)?(\S+)/i);
      if (fromMatch) {
        const baseImg = fromMatch[1];
        if (baseImg.toLowerCase() !== 'scratch' && !baseImg.includes('@sha256:')) {
          findings.push(this.createNormalizedFinding({
            ruleId: 'SP-CONT-DIGEST-MISSING',
            severity: 'HIGH',
            controlId: 'MNT-02.2',
            file: filename,
            line: lineNum,
            column: 1,
            message: `Base image "${baseImg}" is not pinned to an immutable SHA-256 digest.`,
            details: { image: baseImg, recommendation: 'Pin to immutable digest: image@sha256:<hash>' }
          }));
        }
      }

      // 2. USER directive check
      const userMatch = rawLine.match(/^USER\s+(\S+)/i);
      if (userMatch) {
        hasUser = true;
        currentUser = userMatch[1].toLowerCase();
        if (currentUser === 'root' || currentUser === '0') {
          findings.push(this.createNormalizedFinding({
            ruleId: 'SP-CONT-ROOT-USER',
            severity: 'HIGH',
            controlId: 'MNT-02.2',
            file: filename,
            line: lineNum,
            column: 1,
            message: 'Dockerfile explicitly sets execution user to root (USER root / 0).',
            details: { user: currentUser }
          }));
        }
      }

      // 3. Secrets in ENV / ARG
      const envArgMatch = rawLine.match(/^(?:ENV|ARG)\s+([A-Za-z0-9_-]+)=(.*)/i);
      if (envArgMatch) {
        const varName = envArgMatch[1].toUpperCase();
        const varValue = envArgMatch[2];
        const secretKeywords = ['PASSWORD', 'SECRET', 'TOKEN', 'KEY', 'APIKEY', 'AUTH', 'CREDENTIALS'];
        if (secretKeywords.some(kw => varName.includes(kw)) && varValue && !varValue.startsWith('$')) {
          findings.push(this.createNormalizedFinding({
            ruleId: 'SP-CONT-SECRET-EXPOSURE',
            severity: 'CRITICAL',
            controlId: 'SEC-01.2',
            file: filename,
            line: lineNum,
            column: 1,
            message: `Potential hardcoded credential or secret found in Dockerfile ${envArgMatch[0].split(' ')[0]} directive: "${varName}".`,
            details: { variable: varName }
          }));
        }
      }

      // 4. Insecure curl/wget piping
      if (/(?:curl|wget)\s+[^|]+\|\s*(?:sh|bash)/i.test(rawLine)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-CONT-INSECURE-DOWNLOAD',
          severity: 'HIGH',
          controlId: 'MNT-02.2',
          file: filename,
          line: lineNum,
          column: 1,
          message: 'Piping remote downloads directly into shell (curl | sh) without integrity verification.',
          details: { snippet: rawLine }
        }));
      }
    }

    // If Dockerfile has no USER directive at all
    if (!hasUser) {
      findings.push(this.createNormalizedFinding({
        ruleId: 'SP-CONT-ROOT-USER',
        severity: 'HIGH',
        controlId: 'MNT-02.2',
        file: filename,
        line: 1,
        column: 1,
        message: 'Dockerfile does not declare a non-root USER. Container will execute as root by default.',
        details: { recommendation: 'Add "USER <non-root-uid>" before ENTRYPOINT/CMD.' }
      }));
    }

    return findings;
  }

  /**
   * Ingests and normalizes container vulnerability reports (Trivy JSON, Grype JSON, etc.).
   * 
   * @param {Object} reportData 
   * @returns {Array<Object>} Normalized findings with Risk Priority Score
   */
  ingestVulnerabilityReport(reportData) {
    const findings = [];
    if (!reportData) return findings;

    // Trivy JSON format
    if (Array.isArray(reportData.Results)) {
      for (const res of reportData.Results) {
        const target = res.Target || 'container_image';
        if (Array.isArray(res.Vulnerabilities)) {
          for (const v of res.Vulnerabilities) {
            const cvssScore = v.CVSS ? (v.CVSS.nvd ? v.CVSS.nvd.V3Score : (v.CVSS.redhat ? v.CVSS.redhat.V3Score : null)) : null;
            const rps = calculateRiskPriority({
              cvss_score: cvssScore,
              severity: v.Severity,
              context: { scope: 'runtime', transitive: true },
              has_fix: Boolean(v.FixedVersion)
            });

            findings.push(this.createNormalizedFinding({
              ruleId: v.VulnerabilityID || 'CONTAINER_VULN',
              severity: v.Severity || 'MEDIUM',
              controlId: 'MNT-02.2',
              file: target,
              line: 1,
              column: 1,
              message: `[Container OS] ${v.PkgName}@${v.InstalledVersion}: ${v.Title || v.Description || 'Known vulnerability'} (RPS: ${rps.score} - ${rps.category})`,
              details: {
                package: v.PkgName,
                installed_version: v.InstalledVersion,
                fixed_version: v.FixedVersion || null,
                cvss_score: cvssScore,
                risk_priority: rps
              }
            }));
          }
        }
      }
    }

    // Grype JSON format
    if (Array.isArray(reportData.matches)) {
      for (const m of reportData.matches) {
        const vuln = m.vulnerability || {};
        const art = m.artifact || {};
        const cvss = Array.isArray(vuln.cvss) && vuln.cvss.length > 0 ? vuln.cvss[0].metrics.baseScore : null;
        const rps = calculateRiskPriority({
          cvss_score: cvss,
          severity: vuln.severity,
          context: { scope: 'runtime', transitive: true },
          has_fix: Array.isArray(vuln.fix && vuln.fix.versions) && vuln.fix.versions.length > 0
        });

        findings.push(this.createNormalizedFinding({
          ruleId: vuln.id || 'CONTAINER_VULN',
          severity: vuln.severity || 'MEDIUM',
          controlId: 'MNT-02.2',
          file: 'container_filesystem',
          line: 1,
          column: 1,
          message: `[Container OS] ${art.name}@${art.version}: ${vuln.description || vuln.id} (RPS: ${rps.score} - ${rps.category})`,
          details: {
            package: art.name,
            installed_version: art.version,
            risk_priority: rps
          }
        }));
      }
    }

    return findings;
  }

  /**
   * Evaluates container evidence according to policy.
   * 
   * @param {Object} input { dockerfile?: string, imageRef?: string, vulnerabilityReport?: Object }
   * @param {Object} [options]
   * @returns {Object} Standardized adapter output
   */
  parse(input, options = {}) {
    const rawData = input || {};
    const rawHash = this.hashRawData(rawData);
    const findings = [];

    // 1. Reference check
    if (rawData.imageRef) {
      const refCheck = this.validateImageReference(rawData.imageRef);
      if (!refCheck.pinned) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-CONT-DIGEST-MISSING',
          severity: 'HIGH',
          controlId: 'MNT-02.2',
          file: 'ContainerReference',
          line: 1,
          column: 1,
          message: `Container image "${rawData.imageRef}" is not pinned to an immutable digest.`,
          details: refCheck
        }));
      }
    }

    // 2. Dockerfile static check
    if (rawData.dockerfile) {
      findings.push(...this.analyzeDockerfile(rawData.dockerfile, rawData.dockerfilePath || 'Dockerfile'));
    }

    // 3. Vulnerability report check
    if (rawData.vulnerabilityReport) {
      findings.push(...this.ingestVulnerabilityReport(rawData.vulnerabilityReport));
    }

    const criticalOrHighCount = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;

    return {
      adapter_status: criticalOrHighCount > 0 ? ADAPTER_STATUS_FAIL : ADAPTER_STATUS_PASS,
      source_tool: this.sourceTool,
      raw_payload_sha256: rawHash,
      findings: findings,
      summary: {
        total_findings: findings.length,
        critical: findings.filter(f => f.severity === 'CRITICAL').length,
        high: findings.filter(f => f.severity === 'HIGH').length,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW' || f.severity === 'INFO').length
      }
    };
  }
}

module.exports = {
  ContainerAdapter
};
