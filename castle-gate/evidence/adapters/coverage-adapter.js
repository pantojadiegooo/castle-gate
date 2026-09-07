/**
 * Castle Security & Quality Gate — Coverage Adapter
 * 
 * Ingests and parses LCOV coverage files (lcov.info).
 * Extracts:
 * - Line coverage: lines_found, lines_hit, line_pct
 * - Branch coverage: branches_found, branches_hit, branch_pct (first-class metric)
 * - Function coverage: functions_found, functions_hit, function_pct
 * - Per-file breakdown and exact lines/branches uncovered
 * 
 * Semantics:
 * - Empty coverage (found === 0): status 'NO_MEASURABLE_DATA', pct null, is_empty true (NEVER 100%)
 * - Measured coverage (found > 0): status 'MEASURED', pct (hit/found)*100, is_empty false
 * - Corrupt/Malformed input: status 'PARSE_ERROR', adapter_status FAIL, error message
 * - Missing file: status 'FILE_NOT_FOUND', adapter_status FAIL, error message
 */

'use strict';

const fs = require('fs');
const path = require('path');
const {
  BaseEvidenceAdapter,
  ADAPTER_STATUS_PASS,
  ADAPTER_STATUS_FAIL
} = require('./base-adapter');

class CoverageAdapter extends BaseEvidenceAdapter {
  constructor() {
    super('CoverageAdapter', 'LCOV', '1.0.1');
  }

  /**
   * Alias for parsing LCOV string content directly.
   */
  parseLcovContent(content, options = {}) {
    return this.parse(content, options);
  }

  /**
   * Alias for parsing an LCOV file path.
   */
  parseLcovFile(filePath, options = {}) {
    return this.parse(filePath, options);
  }

  /**
   * Parses raw LCOV string or reads from file path.
   * 
   * @param {string} input LCOV string content or absolute/relative file path
   * @param {Object} [options] { requireCoverage, minLineCoverage, minBranchCoverage, basePath }
   * @returns {Object} Normalized Coverage Evidence
   */
  parse(input, options = {}) {
    let rawContent = input;
    let filePath = null;

    if (typeof input !== 'string') {
      return this._buildErrorResult('PARSE_ERROR', 'Input must be an LCOV string or file path.');
    }

    // Check if input is a file path
    if (!input.includes('\n') && (input.endsWith('.info') || input.endsWith('.lcov') || fs.existsSync(input))) {
      filePath = path.resolve(input);
      if (!fs.existsSync(filePath)) {
        return this._buildErrorResult('FILE_NOT_FOUND', `Coverage file not found: "${filePath}"`);
      }
      try {
        rawContent = fs.readFileSync(filePath, 'utf8');
      } catch (err) {
        return this._buildErrorResult('READ_ERROR', `Failed to read coverage file "${filePath}": ${err.message}`);
      }
    }

    if (!rawContent || rawContent.trim().length === 0) {
      return this._buildEmptyResult(filePath, options, 'Empty coverage report content.');
    }

    // Check if file is obviously non-LCOV / binary / corrupt
    if (rawContent.includes('\0') || (!rawContent.includes('SF:') && !rawContent.includes('end_of_record'))) {
      return this._buildErrorResult('PARSE_ERROR', 'Malformed LCOV report: missing SF: or end_of_record tokens.');
    }

    return this._parseLcovRecords(rawContent, filePath, options);
  }

  _parseLcovRecords(rawContent, filePath, options) {
    const rawHash = this.hashRawData(rawContent);
    const lines = rawContent.split(/\r?\n/);

    const files = {};
    let currentFile = null;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;

      if (line.startsWith('SF:')) {
        const sourcePath = line.substring(3).trim();
        currentFile = {
          file: sourcePath,
          lines_found: 0,
          lines_hit: 0,
          branches_found: 0,
          branches_hit: 0,
          functions_found: 0,
          functions_hit: 0,
          da_lines: {},
          uncovered_lines: [],
          uncovered_branches: []
        };
        files[sourcePath] = currentFile;
      } else if (!currentFile) {
        // Line outside SF block
        continue;
      } else if (line.startsWith('DA:')) {
        // DA:<line number>,<execution count>[,<checksum>]
        const parts = line.substring(3).split(',');
        const lineNum = parseInt(parts[0], 10);
        const execCount = parseInt(parts[1], 10);
        if (!isNaN(lineNum) && !isNaN(execCount)) {
          currentFile.da_lines[lineNum] = execCount;
          if (execCount === 0) {
            currentFile.uncovered_lines.push(lineNum);
          }
        }
      } else if (line.startsWith('LF:')) {
        const count = parseInt(line.substring(3), 10);
        if (!isNaN(count)) currentFile.lines_found = count;
      } else if (line.startsWith('LH:')) {
        const count = parseInt(line.substring(3), 10);
        if (!isNaN(count)) currentFile.lines_hit = count;
      } else if (line.startsWith('BRDA:')) {
        // BRDA:<line number>,<block number>,<branch number>,<taken>
        const parts = line.substring(5).split(',');
        const lineNum = parseInt(parts[0], 10);
        const blockNum = parts[1];
        const branchNum = parts[2];
        const taken = parts[3] ? parts[3].trim() : '-';

        currentFile.branches_found++;
        if (taken !== '-' && taken !== '0') {
          currentFile.branches_hit++;
        } else {
          currentFile.uncovered_branches.push({
            line: lineNum,
            block: blockNum,
            branch: branchNum
          });
        }
      } else if (line.startsWith('BRF:')) {
        const count = parseInt(line.substring(4), 10);
        if (!isNaN(count)) currentFile.branches_found = count;
      } else if (line.startsWith('BRH:')) {
        const count = parseInt(line.substring(4), 10);
        if (!isNaN(count)) currentFile.branches_hit = count;
      } else if (line.startsWith('FNF:')) {
        const count = parseInt(line.substring(4), 10);
        if (!isNaN(count)) currentFile.functions_found = count;
      } else if (line.startsWith('FNH:')) {
        const count = parseInt(line.substring(4), 10);
        if (!isNaN(count)) currentFile.functions_hit = count;
      } else if (line === 'end_of_record') {
        // If LF/LH were not explicitly provided, derive from DA lines
        const daKeys = Object.keys(currentFile.da_lines);
        if (currentFile.lines_found === 0 && daKeys.length > 0) {
          currentFile.lines_found = daKeys.length;
          currentFile.lines_hit = daKeys.filter(k => currentFile.da_lines[k] > 0).length;
        }
        currentFile = null;
      }
    }

    // Aggregate totals across all files
    let totalLinesFound = 0;
    let totalLinesHit = 0;
    let totalBranchesFound = 0;
    let totalBranchesHit = 0;
    let totalFunctionsFound = 0;
    let totalFunctionsHit = 0;

    const fileSummaries = [];
    for (const [sourcePath, fileData] of Object.entries(files)) {
      totalLinesFound += fileData.lines_found;
      totalLinesHit += fileData.lines_hit;
      totalBranchesFound += fileData.branches_found;
      totalBranchesHit += fileData.branches_hit;
      totalFunctionsFound += fileData.functions_found;
      totalFunctionsHit += fileData.functions_hit;

      const fileLinePct = fileData.lines_found > 0 
        ? Number(((fileData.lines_hit / fileData.lines_found) * 100).toFixed(2)) 
        : null;
      const fileBranchPct = fileData.branches_found > 0 
        ? Number(((fileData.branches_hit / fileData.branches_found) * 100).toFixed(2)) 
        : null;

      fileSummaries.push({
        file: sourcePath,
        lines: { found: fileData.lines_found, hit: fileData.lines_hit, pct: fileLinePct },
        branches: { found: fileData.branches_found, hit: fileData.branches_hit, pct: fileBranchPct },
        functions: { found: fileData.functions_found, hit: fileData.functions_hit },
        uncovered_lines: fileData.uncovered_lines,
        uncovered_branches: fileData.uncovered_branches
      });
    }

    // Check for empty measurable data
    const isEmpty = totalLinesFound === 0;
    const linePct = isEmpty ? null : Number(((totalLinesHit / totalLinesFound) * 100).toFixed(2));
    const branchPct = totalBranchesFound > 0 ? Number(((totalBranchesHit / totalBranchesFound) * 100).toFixed(2)) : null;
    const functionPct = totalFunctionsFound > 0 ? Number(((totalFunctionsHit / totalFunctionsFound) * 100).toFixed(2)) : null;

    const findings = [];
    let adapterStatus = ADAPTER_STATUS_PASS;

    if (isEmpty) {
      if (options.requireCoverage) {
        adapterStatus = ADAPTER_STATUS_FAIL;
        findings.push(this.createNormalizedFinding({
          ruleId: 'QP-COV-EMPTY',
          severity: 'CRITICAL',
          message: 'Coverage report contains no measurable executable lines (lines_found = 0), but coverage is required.',
          file: filePath || 'lcov.info',
          line: 1,
          details: { total_lines_found: 0 }
        }));
      }
    } else {
      if (typeof options.minLineCoverage === 'number' && linePct !== null && linePct < options.minLineCoverage) {
        adapterStatus = ADAPTER_STATUS_FAIL;
        findings.push(this.createNormalizedFinding({
          ruleId: 'QP-COV-01',
          severity: 'HIGH',
          message: `Measured line coverage ${linePct}% is below required threshold ${options.minLineCoverage}%.`,
          file: filePath || 'lcov.info',
          line: 1,
          details: { actual: linePct, expected: options.minLineCoverage }
        }));
      }
      if (typeof options.minBranchCoverage === 'number' && branchPct !== null && branchPct < options.minBranchCoverage) {
        adapterStatus = ADAPTER_STATUS_FAIL;
        findings.push(this.createNormalizedFinding({
          ruleId: 'QP-BRANCH-01',
          severity: 'HIGH',
          message: `Measured branch coverage ${branchPct}% is below required threshold ${options.minBranchCoverage}%.`,
          file: filePath || 'lcov.info',
          line: 1,
          details: { actual: branchPct, expected: options.minBranchCoverage }
        }));
      }
    }

    return {
      adapter_status: adapterStatus,
      source_tool: this.sourceTool,
      format: 'lcov',
      file_path: filePath,
      metrics: {
        line_coverage: {
          found: totalLinesFound,
          hit: totalLinesHit,
          pct: linePct,
          status: isEmpty ? 'NO_MEASURABLE_DATA' : 'MEASURED',
          is_empty: isEmpty
        },
        branch_coverage: {
          found: totalBranchesFound,
          hit: totalBranchesHit,
          pct: branchPct,
          status: totalBranchesFound === 0 ? 'NO_MEASURABLE_DATA' : 'MEASURED',
          is_empty: totalBranchesFound === 0
        },
        function_coverage: {
          found: totalFunctionsFound,
          hit: totalFunctionsHit,
          pct: functionPct,
          status: totalFunctionsFound === 0 ? 'NO_MEASURABLE_DATA' : 'MEASURED',
          is_empty: totalFunctionsFound === 0
        },
        files_count: Object.keys(files).length
      },
      files: fileSummaries,
      files_summary: fileSummaries,
      findings: findings,
      raw_hash: rawHash,
      provenance: {
        adapter: this.adapterName,
        version: this.version,
        parsed_at: new Date().toISOString()
      }
    };
  }

  _buildEmptyResult(filePath, options, reason) {
    const findings = [];
    let adapterStatus = ADAPTER_STATUS_PASS;

    if (options.requireCoverage) {
      adapterStatus = ADAPTER_STATUS_FAIL;
      findings.push(this.createNormalizedFinding({
        ruleId: 'QP-COV-EMPTY',
        severity: 'CRITICAL',
        message: `Coverage report is empty: ${reason}. Coverage is mandatory.`,
        file: filePath || 'lcov.info',
        line: 1,
        details: { reason }
      }));
    }

    return {
      adapter_status: adapterStatus,
      source_tool: this.sourceTool,
      format: 'lcov',
      file_path: filePath,
      metrics: {
        line_coverage: { found: 0, hit: 0, pct: null, status: 'NO_MEASURABLE_DATA', is_empty: true },
        branch_coverage: { found: 0, hit: 0, pct: null, status: 'NO_MEASURABLE_DATA', is_empty: true },
        function_coverage: { found: 0, hit: 0, pct: null, status: 'NO_MEASURABLE_DATA', is_empty: true },
        files_count: 0
      },
      files: [],
      files_summary: [],
      findings: findings,
      raw_hash: this.hashRawData(''),
      provenance: {
        adapter: this.adapterName,
        version: this.version,
        parsed_at: new Date().toISOString()
      }
    };
  }

  _buildErrorResult(status, errorMessage) {
    return {
      adapter_status: ADAPTER_STATUS_FAIL,
      source_tool: this.sourceTool,
      format: 'lcov',
      status: status,
      error: errorMessage,
      metrics: {
        line_coverage: { found: 0, hit: 0, pct: null, status: status, is_empty: true },
        branch_coverage: { found: 0, hit: 0, pct: null, status: status, is_empty: true },
        function_coverage: { found: 0, hit: 0, pct: null, status: status, is_empty: true },
        files_count: 0
      },
      files: [],
      files_summary: [],
      findings: [
        this.createNormalizedFinding({
          ruleId: `QP-COV-${status}`,
          severity: 'CRITICAL',
          message: errorMessage,
          file: 'lcov.info',
          line: 1,
          details: { error: errorMessage }
        })
      ],
      raw_hash: null,
      provenance: {
        adapter: this.adapterName,
        version: this.version,
        parsed_at: new Date().toISOString()
      }
    };
  }
}

module.exports = {
  CoverageAdapter
};
