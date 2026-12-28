/**
 * Castle Security & Quality Gate — Castle Duplication Probe (Native CPD)
 * 
 * High-performance, deterministic Copy-Paste Detector (CPD) for JavaScript, TypeScript,
 * JSX, TSX, and Astro.
 * 
 * Key Features:
 * - Normalized lexical tokenization (comments, whitespace, and trivial boilerplate filtered)
 * - Fixed-window rolling hash indexing (W = 30 tokens default)
 * - Explicit real-content token verification to eliminate hash collisions
 * - Maximal contiguous block expansion (no micro-window spam)
 * - Disjoint interval union per file: duplicated lines counted exactly once, preventing
 *   overlapping window line inflation
 * - Strict DoS safety limits with transparent non-permissive reporting:
 *   `analysis_complete: false` + `limit_reached` ensures fail-closed behavior when required.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { BaseAnalyzer } = require('./base-analyzer');

const TARGET_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs',
  '.ts', '.mts', '.cts',
  '.jsx', '.tsx',
  '.astro'
]);

const DEFAULT_LIMITS = {
  WINDOW_SIZE_TOKENS: 30,
  MAX_FILES: 500,
  MAX_LINES_PER_FILE: 3000,
  MAX_CLONES_STORED: 200,
  TIMEOUT_MS: 10000 // 10 seconds
};

class CastleDuplicationProbe extends BaseAnalyzer {
  constructor() {
    super('CastleDuplicationProbe', '1.0.1');
    // Caps its own file count (analysis_complete/limit_reached) below the global guard limit.
    this.selfManagedFileLimit = true;
  }

  /**
   * Performs duplication analysis over the target directory.
   * 
   * @param {string} targetDir Target directory path
   * @param {Object} [options] Analysis configuration
   * @returns {Object} Probe analysis results
   */
  analyze(targetDir, options = {}) {
    const startTime = Date.now();
    const windowSize = options.windowSize || DEFAULT_LIMITS.WINDOW_SIZE_TOKENS;
    const maxFiles = options.maxFiles || DEFAULT_LIMITS.MAX_FILES;
    const maxLinesPerFile = options.maxLinesPerFile || DEFAULT_LIMITS.MAX_LINES_PER_FILE;
    const maxClones = options.maxClones || DEFAULT_LIMITS.MAX_CLONES_STORED;
    const timeoutMs = options.timeoutMs || DEFAULT_LIMITS.TIMEOUT_MS;
    const maxDuplicationPct = typeof options.maxDuplicationPct === 'number' ? options.maxDuplicationPct : null;
    const requireDuplication = options.requireDuplication === true;

    // Discover eligible source files
    const allFiles = this.discoverFiles(targetDir, {
      allowedExtensions: TARGET_EXTENSIONS,
      maxFiles: maxFiles + 1
    });

    let analysisComplete = true;
    let limitReached = null;
    let limitDetails = null;

    let filesToProcess = allFiles;
    if (allFiles.length > maxFiles) {
      analysisComplete = false;
      limitReached = 'LIMIT_MAX_FILES';
      limitDetails = `Target directory contains ${allFiles.length} source files, exceeding safety limit of ${maxFiles}.`;
      filesToProcess = allFiles.slice(0, maxFiles);
    }

    const tokenizedFiles = [];
    let totalLoc = 0;

    // Phase 1: Tokenize eligible files
    for (let i = 0; i < filesToProcess.length; i++) {
      if (Date.now() - startTime > timeoutMs) {
        analysisComplete = false;
        limitReached = 'TIMEOUT';
        limitDetails = `Duplication analysis timed out after ${Date.now() - startTime}ms.`;
        break;
      }

      const filePath = filesToProcess[i];
      const content = this.safeReadFile(filePath);
      if (!content) continue;

      const lines = content.split(/\r?\n/);
      const fileLoc = lines.length;
      totalLoc += fileLoc;

      if (fileLoc > maxLinesPerFile) {
        analysisComplete = false;
        limitReached = 'LIMIT_MAX_LINES';
        limitDetails = `File "${path.basename(filePath)}" has ${fileLoc} lines, exceeding safety limit of ${maxLinesPerFile}.`;
        continue;
      }

      const relPath = path.relative(targetDir, filePath).replace(/\\/g, '/');
      const tokens = this.tokenize(content);

      if (tokens.length >= windowSize) {
        tokenizedFiles.push({
          file: relPath,
          absolutePath: filePath,
          tokens: tokens,
          loc: fileLoc
        });
      }
    }

    // Phase 2: Index rolling windows into hash map
    // Hash -> Array<{ fileIndex, tokenIdx, startLine, endLine }>
    const windowIndex = new Map();

    for (let fIdx = 0; fIdx < tokenizedFiles.length; fIdx++) {
      if (limitReached && !analysisComplete && limitReached === 'TIMEOUT') break;

      const { tokens } = tokenizedFiles[fIdx];
      const maxStart = tokens.length - windowSize;

      for (let tIdx = 0; tIdx <= maxStart; tIdx++) {
        // Fast hash of window tokens
        const windowSlice = tokens.slice(tIdx, tIdx + windowSize);
        const hash = this._computeWindowHash(windowSlice);

        let bucket = windowIndex.get(hash);
        if (!bucket) {
          bucket = [];
          windowIndex.set(hash, bucket);
        }

        bucket.push({
          fileIndex: fIdx,
          tokenIdx: tIdx,
          startLine: windowSlice[0].line,
          endLine: windowSlice[windowSize - 1].line
        });
      }
    }

    // Phase 3 & 4: Anti-collision verification, block expansion, and clone detection
    const fileIntervals = {};
    for (let fIdx = 0; fIdx < tokenizedFiles.length; fIdx++) {
      fileIntervals[tokenizedFiles[fIdx].file] = [];
    }

    const clones = [];
    const visitedPairs = new Set(); // Prevent evaluating identical token offsets repeatedly

    for (const [hash, occurrences] of windowIndex.entries()) {
      if (occurrences.length < 2) continue;

      if (clones.length >= maxClones) {
        if (analysisComplete) {
          analysisComplete = false;
          limitReached = 'LIMIT_MAX_CLONES';
          limitDetails = `Clones count reached maximum storage limit of ${maxClones}.`;
        }
        break;
      }

      for (let i = 0; i < occurrences.length; i++) {
        for (let j = i + 1; j < occurrences.length; j++) {
          const occA = occurrences[i];
          const occB = occurrences[j];

          // Skip self-overlapping windows in same file that are within window distance
          if (occA.fileIndex === occB.fileIndex && Math.abs(occA.tokenIdx - occB.tokenIdx) < windowSize) {
            continue;
          }

          const pairKey = `${occA.fileIndex}:${occA.tokenIdx}:${occB.fileIndex}:${occB.tokenIdx}`;
          if (visitedPairs.has(pairKey)) continue;

          const tokensA = tokenizedFiles[occA.fileIndex].tokens;
          const tokensB = tokenizedFiles[occB.fileIndex].tokens;

          // Phase 3: Anti-Collision Verification — check real tokens match exactly
          if (!this._areTokensEqual(tokensA, occA.tokenIdx, tokensB, occB.tokenIdx, windowSize)) {
            continue; // Hash collision discarded!
          }

          // Phase 4: Extend match into maximal contiguous block
          let matchLength = windowSize;
          while (
            occA.tokenIdx + matchLength < tokensA.length &&
            occB.tokenIdx + matchLength < tokensB.length &&
            this._areSingleTokensEqual(tokensA[occA.tokenIdx + matchLength], tokensB[occB.tokenIdx + matchLength])
          ) {
            matchLength++;
          }

          // Mark covered sub-windows as visited
          for (let step = 0; step < matchLength - windowSize + 1; step++) {
            visitedPairs.add(`${occA.fileIndex}:${occA.tokenIdx + step}:${occB.fileIndex}:${occB.tokenIdx + step}`);
          }

          const fileA = tokenizedFiles[occA.fileIndex].file;
          const fileB = tokenizedFiles[occB.fileIndex].file;

          const startLineA = tokensA[occA.tokenIdx].line;
          const endLineA = tokensA[occA.tokenIdx + matchLength - 1].line;
          const startLineB = tokensB[occB.tokenIdx].line;
          const endLineB = tokensB[occB.tokenIdx + matchLength - 1].line;

          fileIntervals[fileA].push([startLineA, endLineA]);
          fileIntervals[fileB].push([startLineB, endLineB]);

          if (clones.length < maxClones) {
            clones.push({
              clone_id: `CPD-CLONE-${clones.length + 1}`,
              token_count: matchLength,
              source_a: { file: fileA, start_line: startLineA, end_line: endLineA, lines_count: endLineA - startLineA + 1 },
              source_b: { file: fileB, start_line: startLineB, end_line: endLineB, lines_count: endLineB - startLineB + 1 }
            });
          }
        }
      }
    }

    // Phase 5: Disjoint Interval Union per File
    let totalDuplicatedLines = 0;
    const fileDuplicationDetails = [];

    for (const [relPath, intervals] of Object.entries(fileIntervals)) {
      const merged = this._mergeIntervals(intervals);
      const dupLines = merged.reduce((sum, [start, end]) => sum + (end - start + 1), 0);
      totalDuplicatedLines += dupLines;

      if (dupLines > 0) {
        fileDuplicationDetails.push({
          file: relPath,
          duplicated_lines: dupLines,
          merged_intervals: merged
        });
      }
    }

    const duplicationPct = totalLoc > 0 
      ? Number(((totalDuplicatedLines / totalLoc) * 100).toFixed(2)) 
      : 0.0;

    const findings = [];
    let probeStatus = 'PASS';

    // Evaluation against quality policies and limits
    if (!analysisComplete) {
      if (requireDuplication) {
        probeStatus = 'FAIL';
        findings.push({
          rule_id: 'QP-DUP-INCOMPLETE',
          source_tool: this.name,
          severity: 'CRITICAL',
          message: `Duplication analysis did not complete due to limit: ${limitReached} (${limitDetails}). Fail-closed enforced.`,
          file: 'repository',
          line: 1,
          details: { limit_reached: limitReached, details: limitDetails }
        });
      }
    }

    if (typeof maxDuplicationPct === 'number' && duplicationPct > maxDuplicationPct) {
      probeStatus = 'FAIL';
      findings.push({
        rule_id: 'QP-DUP-01',
        source_tool: this.name,
        severity: 'HIGH',
        message: `Measured code duplication ${duplicationPct}% exceeds maximum allowed threshold of ${maxDuplicationPct}%.`,
        file: 'repository',
        line: 1,
        details: {
          actual_duplication_pct: duplicationPct,
          max_allowed_pct: maxDuplicationPct,
          duplicated_lines: totalDuplicatedLines,
          total_loc: totalLoc,
          clones_count: clones.length
        }
      });
    }

    return {
      probe_status: probeStatus,
      analysis_complete: analysisComplete,
      limit_reached: limitReached,
      limit_details: limitDetails,
      controls: {},
      gate_evidence: {
        duplication_metrics: {
          analysis_complete: analysisComplete,
          limit_reached: limitReached,
          total_loc: totalLoc,
          duplicated_lines: totalDuplicatedLines,
          duplication_pct: duplicationPct,
          clones_count: clones.length,
          files_analyzed: tokenizedFiles.length,
          window_size_tokens: windowSize
        },
        clones: clones,
        file_details: fileDuplicationDetails
      },
      findings: findings
    };
  }

  /**
   * Fast lexical tokenizer for JavaScript / TypeScript / JSX / TSX / Astro.
   * Strips comments, whitespace, and trivial import boilerplate.
   */
  tokenize(content) {
    const tokens = [];
    const length = content.length;
    let idx = 0;
    let line = 1;
    let col = 1;

    // Filter out trivial import blocks at top of file
    const cleanContent = content.replace(/^import\s+[\s\S]*?from\s+['"][^'"]+['"];?/gm, (m) => {
      const newlines = (m.match(/\n/g) || []).length;
      return '\n'.repeat(newlines);
    });

    const KEYWORDS = new Set([
      'function', 'class', 'const', 'let', 'var', 'if', 'else', 'switch',
      'case', 'default', 'for', 'while', 'do', 'return', 'try', 'catch',
      'finally', 'throw', 'new', 'this', 'async', 'await', 'typeof',
      'instanceof', 'export', 'import', 'from', 'as', 'extends', 'super'
    ]);

    while (idx < length) {
      const ch = cleanContent[idx];

      // Newline
      if (ch === '\n') {
        line++;
        col = 1;
        idx++;
        continue;
      }
      if (ch === '\r') {
        idx++;
        continue;
      }

      // Whitespace
      if (ch === ' ' || ch === '\t') {
        col++;
        idx++;
        continue;
      }

      // Single line comment: //
      if (ch === '/' && cleanContent[idx + 1] === '/') {
        idx += 2;
        while (idx < length && cleanContent[idx] !== '\n') {
          idx++;
        }
        continue;
      }

      // Multi-line comment: /* ... */
      if (ch === '/' && cleanContent[idx + 1] === '*') {
        idx += 2;
        while (idx < length && !(cleanContent[idx] === '*' && cleanContent[idx + 1] === '/')) {
          if (cleanContent[idx] === '\n') {
            line++;
            col = 1;
          } else {
            col++;
          }
          idx++;
        }
        idx += 2;
        continue;
      }

      // String literal
      if (ch === '"' || ch === "'" || ch === '`') {
        const quote = ch;
        const startLine = line;
        const startCol = col;
        idx++;
        col++;
        while (idx < length && cleanContent[idx] !== quote) {
          if (cleanContent[idx] === '\\') {
            idx++;
            col++;
          } else if (cleanContent[idx] === '\n') {
            line++;
            col = 1;
          } else {
            col++;
          }
          idx++;
        }
        idx++; // skip closing quote
        col++;
        tokens.push({ type: 'LIT_STR', value: 'STR', line: startLine, col: startCol });
        continue;
      }

      // Number literal
      if (/[0-9]/.test(ch)) {
        const startLine = line;
        const startCol = col;
        while (idx < length && /[0-9.a-fA-FxX]/.test(cleanContent[idx])) {
          idx++;
          col++;
        }
        tokens.push({ type: 'LIT_NUM', value: 'NUM', line: startLine, col: startCol });
        continue;
      }

      // Identifier / Keyword
      if (/[a-zA-Z_$]/.test(ch)) {
        const startLine = line;
        const startCol = col;
        let word = '';
        while (idx < length && /[a-zA-Z0-9_$]/.test(cleanContent[idx])) {
          word += cleanContent[idx];
          idx++;
          col++;
        }
        if (KEYWORDS.has(word)) {
          tokens.push({ type: `KW_${word.toUpperCase()}`, value: word, line: startLine, col: startCol });
        } else {
          tokens.push({ type: `ID_${word}`, value: word, line: startLine, col: startCol });
        }
        continue;
      }

      // Operators and punctuation
      const twoChar = cleanContent.substr(idx, 2);
      const threeChar = cleanContent.substr(idx, 3);
      if (['===', '!==', '>>>'].includes(threeChar)) {
        tokens.push({ type: `OP_${threeChar}`, value: threeChar, line: line, col: col });
        idx += 3;
        col += 3;
        continue;
      }
      if (['==', '!=', '<=', '>=', '&&', '||', '++', '--', '=>', '+=', '-=', '*=', '/='].includes(twoChar)) {
        tokens.push({ type: `OP_${twoChar}`, value: twoChar, line: line, col: col });
        idx += 2;
        col += 2;
        continue;
      }

      // Single char operator / delimiter
      tokens.push({ type: `PUNCT_${ch}`, value: ch, line: line, col: col });
      idx++;
      col++;
    }

    return tokens;
  }

  /**
   * Fast window hash for indexing.
   */
  _computeWindowHash(tokenSlice) {
    const raw = tokenSlice.map(t => t.type).join(',');
    return crypto.createHash('sha256').update(raw, 'utf8').digest('hex').substring(0, 16);
  }

  /**
   * Compares two token slices of length W for exact sequence equality (Anti-Collision).
   */
  _areTokensEqual(tokensA, startA, tokensB, startB, length) {
    for (let k = 0; k < length; k++) {
      if (!this._areSingleTokensEqual(tokensA[startA + k], tokensB[startB + k])) {
        return false;
      }
    }
    return true;
  }

  _areTokenWindowsEqual(tokensA, startA, tokensB, startB, length) {
    return this._areTokensEqual(tokensA, startA, tokensB, startB, length);
  }

  _areSingleTokensEqual(tA, tB) {
    if (!tA || !tB) return false;
    return tA.type === tB.type && tA.value === tB.value;
  }

  /**
   * Merges overlapping or contiguous intervals into disjoint intervals.
   * Example: [[10, 40], [11, 41]] -> [[10, 41]] (32 lines, not 62 lines)
   */
  _mergeIntervals(intervals) {
    if (!intervals || intervals.length === 0) return [];
    intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1]);

    const merged = [intervals[0].slice()];
    for (let i = 1; i < intervals.length; i++) {
      const curr = intervals[i];
      const last = merged[merged.length - 1];

      if (curr[0] <= last[1] + 1) {
        last[1] = Math.max(last[1], curr[1]);
      } else {
        merged.push(curr.slice());
      }
    }
    return merged;
  }
}

module.exports = {
  CastleDuplicationProbe,
  DEFAULT_LIMITS
};
