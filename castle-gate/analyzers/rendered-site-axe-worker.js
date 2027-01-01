/**
 * Castle Security & Quality Gate — axe-core worker for the Rendered Site Probe.
 *
 * Runs in a separate, short-lived Node process (spawned with an empty environment,
 * --disallow-code-generation-from-strings and --no-addons) so that the jsdom/axe globals
 * never leak into the gate process and a hostile page cannot stall the engine.
 *
 * Input (stdin, JSON):  { rules: [ruleId...], pages: [{ rel, html }] }
 * Output (stdout, JSON): { axe_version, pages: [{ rel, violations, incomplete, rule_errors }] }
 *
 * Page scripts are NEVER executed: jsdom is created without `runScripts` and without
 * `resources`, so <script>, inline handlers and subresources stay inert.
 */

'use strict';

const MAX_NODES_PER_RULE = 20;
const MAX_SNIPPET = 200;

function readStdin() {
  const chunks = [];
  const fs = require('fs');
  const buf = Buffer.alloc(1 << 16);
  for (;;) {
    let n;
    try {
      n = fs.readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      if (err.code === 'EAGAIN') continue;
      if (err.code === 'EOF') break;
      throw err;
    }
    if (n === 0) break;
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isErrorResult(ruleResult) {
  if (ruleResult.error) return true;
  for (const node of ruleResult.nodes || []) {
    for (const check of [].concat(node.any || [], node.all || [], node.none || [])) {
      if (check && check.id === 'error-occurred') return true;
    }
  }
  return false;
}

async function main() {
  const input = JSON.parse(readStdin());
  if (!input || !Array.isArray(input.pages) || !Array.isArray(input.rules) || input.rules.length === 0) {
    throw new Error('Invalid worker input.');
  }
  const { JSDOM, VirtualConsole } = require('jsdom');
  const axePath = require.resolve('axe-core');
  let axeVersion = null;
  const out = [];

  for (const page of input.pages) {
    // Scripts and subresource loading stay disabled (no runScripts, no resources).
    const dom = new JSDOM(String(page.html), { virtualConsole: new VirtualConsole() });
    try {
      global.window = dom.window;
      global.document = dom.window.document;
      // axe-core binds to the global window when loaded; load a fresh copy per document.
      delete require.cache[axePath];
      const axe = require(axePath);
      axeVersion = axe.version;
      const known = new Set(axe.getRules().map(r => r.ruleId));
      const missing = input.rules.filter(r => !known.has(r));
      const result = await axe.run(dom.window.document, {
        runOnly: { type: 'rule', values: input.rules.filter(r => known.has(r)) },
        resultTypes: ['violations', 'incomplete'],
        elementRef: false,
        selectors: true,
        ancestry: false,
        xpath: false
      });
      const ruleErrors = missing.slice();
      const incomplete = [];
      for (const r of result.incomplete || []) {
        if (isErrorResult(r)) ruleErrors.push(r.id);
        else incomplete.push({ id: r.id, count: (r.nodes || []).length });
      }
      out.push({
        rel: page.rel,
        violations: (result.violations || []).map(v => ({
          id: v.id,
          impact: v.impact || null,
          help: String(v.help || '').slice(0, MAX_SNIPPET),
          count: (v.nodes || []).length,
          nodes: (v.nodes || []).slice(0, MAX_NODES_PER_RULE).map(n => ({
            target: Array.isArray(n.target) ? n.target.map(String).join(' ').slice(0, MAX_SNIPPET) : null,
            html: String(n.html || '').slice(0, MAX_SNIPPET)
          }))
        })),
        incomplete,
        rule_errors: ruleErrors
      });
    } finally {
      delete global.window;
      delete global.document;
      dom.window.close();
    }
  }
  process.stdout.write(JSON.stringify({ axe_version: axeVersion, pages: out }));
}

main().then(
  () => process.exit(0),
  err => {
    process.stderr.write(String(err && err.message ? err.message : err).slice(0, 500));
    process.exit(2);
  }
);
