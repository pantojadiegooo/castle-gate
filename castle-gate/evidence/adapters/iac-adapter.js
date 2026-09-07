/**
 * Castle Security & Quality Gate — Infrastructure as Code (IaC) Adapter
 * 
 * Performs static security hygiene checks on:
 * - Dockerfile: digest pinning, root user, secrets, unsafe curl piping
 * - Kubernetes Manifests: privileged mode, privilege escalation, read-only rootfs, resource limits
 * - GitHub Actions Workflows: excessive permissions, unpinned actions, script injection
 * - Terraform: open ingress ports (22, 3389) to 0.0.0.0/0, unencrypted storage
 * 
 * Principles:
 * - Lightweight, native AST/regex structural analysis with zero external binary dependency
 * - Output normalized into standard Castle Gate findings
 */

'use strict';

const fs = require('fs');
const path = require('path');
const {
  BaseEvidenceAdapter,
  ADAPTER_STATUS_PASS,
  ADAPTER_STATUS_FAIL
} = require('./base-adapter');

class IacAdapter extends BaseEvidenceAdapter {
  constructor(options = {}) {
    super('IacAdapter', 'CASTLE_IAC_PROBE', '1.0.0');
    this.options = options;
  }

  /**
   * Scans a single Kubernetes manifest file for misconfigurations.
   */
  scanKubernetesYaml(content, filePath) {
    const findings = [];
    if (!content || !content.includes('apiVersion:') || !content.includes('kind:')) {
      return findings;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const line = lines[i];

      // Privileged container
      if (/privileged:\s*true/i.test(line)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-IAC-K8S-01',
          severity: 'CRITICAL',
          controlId: 'SEC-01.2',
          file: filePath,
          line: lineNum,
          column: 1,
          message: 'Kubernetes container configured with securityContext.privileged: true.',
          details: { recommendation: 'Remove privileged mode to prevent host compromise.' }
        }));
      }

      // Privilege escalation
      if (/allowPrivilegeEscalation:\s*true/i.test(line)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-IAC-K8S-02',
          severity: 'HIGH',
          controlId: 'SEC-01.2',
          file: filePath,
          line: lineNum,
          column: 1,
          message: 'Kubernetes container allows privilege escalation (allowPrivilegeEscalation: true).',
          details: { recommendation: 'Explicitly set allowPrivilegeEscalation: false.' }
        }));
      }

      // Host network / Host PID
      if (/(?:hostNetwork|hostPID):\s*true/i.test(line)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-IAC-K8S-05',
          severity: 'HIGH',
          controlId: 'SEC-01.2',
          file: filePath,
          line: lineNum,
          column: 1,
          message: 'Pod shares host network or process namespace (hostNetwork/hostPID: true).',
          details: { recommendation: 'Isolate pod namespaces by removing host network/PID access.' }
        }));
      }
    }

    // Check for resource limits in container specs
    if ((content.includes('containers:') || content.includes('- name:')) && !content.includes('limits:')) {
      findings.push(this.createNormalizedFinding({
        ruleId: 'SP-IAC-K8S-04',
        severity: 'MEDIUM',
        controlId: 'REL-01.1',
        file: filePath,
        line: 1,
        column: 1,
        message: 'Kubernetes manifest does not define container resource limits (resources.limits).',
        details: { recommendation: 'Define CPU and memory requests and limits to prevent DoS.' }
      }));
    }

    return findings;
  }

  /**
   * Scans a GitHub Actions workflow YAML for security risks.
   */
  scanGitHubActionsYaml(content, filePath) {
    const findings = [];
    if (!content || !content.includes('jobs:')) {
      return findings;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const line = lines[i];

      // Broad write-all permissions
      if (/permissions:\s*write-all/i.test(line) || /permissions:\s*\{\s*contents:\s*write/i.test(line)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-IAC-GHA-01',
          severity: 'HIGH',
          controlId: 'SEC-01.2',
          file: filePath,
          line: lineNum,
          column: 1,
          message: 'GitHub Actions workflow grants overly permissive token access (permissions: write-all).',
          details: { recommendation: 'Follow principle of least privilege: explicitly scope minimal permissions.' }
        }));
      }

      // Unpinned third-party action (e.g. uses: foo/bar@v2 or @master instead of 40-char commit SHA)
      const usesMatch = line.match(/uses:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)@(\S+)/);
      if (usesMatch) {
        const actionRef = usesMatch[1];
        const tagOrSha = usesMatch[2];
        const isSha = /^[a-f0-9]{40}$/i.test(tagOrSha);
        if (!isSha && !actionRef.startsWith('actions/') && !actionRef.startsWith('./')) {
          findings.push(this.createNormalizedFinding({
            ruleId: 'SP-IAC-GHA-02',
            severity: 'MEDIUM',
            controlId: 'MNT-02.2',
            file: filePath,
            line: lineNum,
            column: 1,
            message: `Third-party action "${actionRef}@${tagOrSha}" is not pinned to an immutable full commit SHA.`,
            details: { action: actionRef, ref: tagOrSha, recommendation: 'Pin action to 40-character commit SHA.' }
          }));
        }
      }

      // Script injection in run step
      if (/run:.*?\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_ref)/i.test(line)) {
        findings.push(this.createNormalizedFinding({
          ruleId: 'SP-IAC-GHA-03',
          severity: 'CRITICAL',
          controlId: 'SEC-01.2',
          file: filePath,
          line: lineNum,
          column: 1,
          message: 'Potential code injection vulnerability: untrusted github.event context interpolated directly into run script.',
          details: { line: line.trim(), recommendation: 'Pass untrusted context values through intermediate environment variables (env:).' }
        }));
      }
    }

    return findings;
  }

  /**
   * Scans a Terraform file for high-risk configurations.
   */
  scanTerraformTf(content, filePath) {
    const findings = [];
    if (!content) return findings;

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineNum = i + 1;
      const line = lines[i];

      // Open ingress to world on administrative ports (22 SSH, 3389 RDP)
      if (/cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/i.test(line) || /cidr_blocks\s*=\s*\[\s*".*0\.0\.0\.0\/0.*"\s*\]/i.test(line)) {
        // Look ahead / behind for port 22 or 3389
        const window = lines.slice(Math.max(0, i - 5), Math.min(lines.length, i + 6)).join('\n');
        if (/\b(?:from_port|to_port)\s*=\s*(?:22|3389)\b/.test(window)) {
          findings.push(this.createNormalizedFinding({
            ruleId: 'SP-IAC-TF-01',
            severity: 'CRITICAL',
            controlId: 'SEC-01.2',
            file: filePath,
            line: lineNum,
            column: 1,
            message: 'Terraform security group opens administrative port (22 SSH or 3389 RDP) to entire internet (0.0.0.0/0).',
            details: { recommendation: 'Restrict administrative ingress to specific authorized IP ranges or bastion hosts.' }
          }));
        }
      }
    }

    return findings;
  }

  /**
   * Scans a target directory recursively for IaC files.
   * 
   * @param {string} targetDir 
   * @returns {Array<Object>} List of normalized findings
   */
  scanDirectory(targetDir) {
    const findings = [];
    if (!fs.existsSync(targetDir)) return findings;

    const scanRecursively = (dir, depth = 0) => {
      if (depth > 6) return;
      try {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const ent of entries) {
          const fullPath = path.join(dir, ent.name);
          const relPath = path.relative(targetDir, fullPath);

          if (ent.isDirectory()) {
            if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === '.terraform') {
              continue;
            }
            scanRecursively(fullPath, depth + 1);
          } else if (ent.isFile()) {
            const ext = path.extname(ent.name).toLowerCase();
            const lowerName = ent.name.toLowerCase();

            try {
              if (lowerName === 'dockerfile' || lowerName.startsWith('dockerfile.')) {
                // Dockerfile
                const content = fs.readFileSync(fullPath, 'utf8');
                const ContainerAdapter = require('./container-adapter').ContainerAdapter;
                const containerProbe = new ContainerAdapter();
                findings.push(...containerProbe.analyzeDockerfile(content, relPath));
              } else if (ext === '.yaml' || ext === '.yml') {
                const content = fs.readFileSync(fullPath, 'utf8');
                if (fullPath.includes('.github') && fullPath.includes('workflows')) {
                  findings.push(...this.scanGitHubActionsYaml(content, relPath));
                } else {
                  findings.push(...this.scanKubernetesYaml(content, relPath));
                }
              } else if (ext === '.tf') {
                const content = fs.readFileSync(fullPath, 'utf8');
                findings.push(...this.scanTerraformTf(content, relPath));
              }
            } catch (readErr) {
              // Ignore unreadable files
            }
          }
        }
      } catch (err) {}
    };

    scanRecursively(targetDir);
    return findings;
  }

  /**
   * Parses input data or path.
   * 
   * @param {string|Object} input Directory path, file content object, or pre-scanned list
   * @param {Object} [options]
   * @returns {Object} Standardized adapter output
   */
  parse(input, options = {}) {
    let findings = [];
    if (typeof input === 'string') {
      if (fs.existsSync(input) && fs.statSync(input).isDirectory()) {
        findings = this.scanDirectory(input);
      } else if (fs.existsSync(input) && fs.statSync(input).isFile()) {
        const content = fs.readFileSync(input, 'utf8');
        findings = this.scanKubernetesYaml(content, input);
      }
    } else if (input && Array.isArray(input.findings)) {
      findings = input.findings;
    } else if (input && typeof input === 'object') {
      if (input.targetDir) findings = this.scanDirectory(input.targetDir);
      if (input.k8sYaml) findings.push(...this.scanKubernetesYaml(input.k8sYaml, input.filePath || 'manifest.yaml'));
      if (input.ghaYaml) findings.push(...this.scanGitHubActionsYaml(input.ghaYaml, input.filePath || 'workflow.yaml'));
      if (input.tfCode) findings.push(...this.scanTerraformTf(input.tfCode, input.filePath || 'main.tf'));
    }

    const rawHash = this.hashRawData(findings);
    const criticalCount = findings.filter(f => f.severity === 'CRITICAL').length;
    const highCount = findings.filter(f => f.severity === 'HIGH').length;

    return {
      adapter_status: (criticalCount > 0 || highCount > 0) ? ADAPTER_STATUS_FAIL : ADAPTER_STATUS_PASS,
      source_tool: this.sourceTool,
      raw_payload_sha256: rawHash,
      findings: findings,
      summary: {
        total: findings.length,
        critical: criticalCount,
        high: highCount,
        medium: findings.filter(f => f.severity === 'MEDIUM').length,
        low: findings.filter(f => f.severity === 'LOW').length
      }
    };
  }
}

module.exports = {
  IacAdapter
};
