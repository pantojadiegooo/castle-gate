/**
 * Castle Gate CLI — `castle-gate panel <build|securitytxt|notice>`
 *
 * Exit codes: 0 success (build: every block of every client verified); 1 build written but some
 * block is "No verificado" (see operator-manifest.json); 3 usage or input error.
 * Nothing is deployed, uploaded or sent: the output is static files for the operator to host.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const panel = require('../panel');

const EXIT = { OK: 0, BAD: 1, CLI: 3 };

const USAGE = `
castle-gate panel — client panel, security.txt and the "Sitio vigilado" notice

  panel build --clients <clients.json> --state-dir <monitor state dir> --out <dir>
              [--seal-dir <published seals dir>] [--reports-dir <dir>] [--rotate-slugs] [--json]
      One private folder per client: <out>/public/<random slug>/ (index.html, status.json,
      panel.js + panel.css with SRI, verified reports). Every block is verified with its signature
      at build time; what does not verify shows "No verificado". <out>/operator-manifest.json maps
      clients to slugs: operator only, never deploy it. Serve ONLY <out>/public, behind
      authentication (docs/PANEL.md). Slugs are kept between builds unless --rotate-slugs.

  panel securitytxt --site <https origin> --contact <mailto:|https:|tel:|e-mail>... --expires <ISO|YYYY-MM-DD|Nd>
              --out <file> [--policy <https>] [--encryption <https>] [--acknowledgments <https>]
              [--hiring <https>] [--languages "es, en"]
      RFC 9116 security.txt (publish at <site>/.well-known/security.txt). --contact is required.

  panel notice --site <https origin> --authority <https seal authority origin> --out <file>
      Small "Sitio vigilado por Castle Gate" HTML snippet linking to the public seal verification.
`;

const SPECS = {
  build: {
    '--clients': ['clients', 'string', true], '--state-dir': ['stateDir', 'string', true], '--out': ['out', 'string', true],
    '--seal-dir': ['sealDir', 'string'], '--reports-dir': ['reportsDir', 'string'], '--rotate-slugs': ['rotateSlugs', 'bool'], '--json': ['json', 'bool']
  },
  securitytxt: {
    '--site': ['site', 'string', true], '--contact': ['contact', 'list', true], '--expires': ['expires', 'string', true], '--out': ['out', 'string', true],
    '--policy': ['policy', 'string'], '--encryption': ['encryption', 'string'], '--acknowledgments': ['acknowledgments', 'string'], '--hiring': ['hiring', 'string'], '--languages': ['languages', 'string']
  },
  notice: { '--site': ['site', 'string', true], '--authority': ['authority', 'string', true], '--out': ['out', 'string', true] }
};

/** Strict parser: unknown flags, positionals, duplicates (lists: duplicate values) and missing values are errors. */
function parsePanelArgs(sub, argv) {
  const specs = SPECS[sub];
  const out = { errors: [], help: false, v: {} };
  for (let i = 0; i < argv.length; i++) {
    let a = String(argv[i]); let inline;
    if (a === '--help' || a === '-h') { out.help = true; continue; }
    if (a.startsWith('--') && a.includes('=')) { inline = a.slice(a.indexOf('=') + 1); a = a.slice(0, a.indexOf('=')); }
    const spec = specs[a];
    if (!spec) { out.errors.push(/^--?[A-Za-z]/.test(a) ? `Unknown option: "${a}".` : `Unexpected argument: "${a}".`); continue; }
    const [key, kind] = spec;
    if (kind === 'bool') {
      if (inline !== undefined) out.errors.push(`Option ${a} does not take a value.`);
      else if (out.v[key]) out.errors.push(`Option ${a} was given more than once.`);
      else out.v[key] = true;
      continue;
    }
    let val = inline;
    if (val === undefined) {
      val = argv[i + 1];
      if (val === undefined || /^--?[A-Za-z]/.test(String(val))) { out.errors.push(`Option ${a} requires a value.`); continue; }
      val = String(val); i++;
    }
    if (val === '') { out.errors.push(`Option ${a} requires a non-empty value.`); continue; }
    if (kind === 'list') {
      out.v[key] = out.v[key] || [];
      if (out.v[key].includes(val)) out.errors.push(`Option ${a} was given the same value twice: "${val}".`);
      else out.v[key].push(val);
      continue;
    }
    if (out.v[key] !== undefined) { out.errors.push(`Option ${a} was given more than once.`); continue; }
    out.v[key] = val;
  }
  if (!out.help) for (const [flag, [key, , req]] of Object.entries(specs)) if (req && out.v[key] === undefined) out.errors.push(`panel ${sub} requires ${flag}.`);
  return out;
}

function err(msg) { console.error(`[CLI ERROR] ${msg}`); return EXIT.CLI; }

function cmdBuild(v, now) {
  const res = panel.buildPanel({ clientsPath: v.clients, stateDir: v.stateDir, sealDir: v.sealDir, reportsDir: v.reportsDir, outDir: v.out, rotateSlugs: !!v.rotateSlugs, now });
  const bad = res.manifest.clients.filter(c => c.unverified_blocks.length);
  if (v.json) {
    process.stdout.write(JSON.stringify({ public_dir: res.publicDir, manifest: res.manifestPath, clients: res.manifest.clients.map(c => ({ id: c.id, overall: c.overall, unverified_blocks: c.unverified_blocks })) }, null, 2) + '\n');
  } else {
    console.log(`[PANEL] ${res.manifest.clients.length} client panel(s) built in ${res.publicDir}`);
    for (const c of res.manifest.clients) console.log(`  ${c.id}: ${c.overall}${c.unverified_blocks.length ? ` — NO VERIFICADO: ${c.unverified_blocks.join(', ')}` : ''}`);
    console.log(`[PANEL] operator manifest (slugs; never deploy it): ${res.manifestPath}`);
    console.log('[PANEL] Serve only the public/ folder, behind authentication (docs/PANEL.md). Nothing was deployed.');
  }
  return bad.length ? EXIT.BAD : EXIT.OK;
}

function writeOut(file, body) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(file, body);
}

function cmdSecurityTxt(v, now) {
  const body = panel.securityTxt.buildSecurityTxt({ site: v.site, contacts: v.contact, expires: v.expires, policy: v.policy, encryption: v.encryption, acknowledgments: v.acknowledgments, hiring: v.hiring, languages: v.languages, now: now === undefined ? undefined : (typeof now === 'function' ? now() : now) });
  writeOut(v.out, body);
  console.log(`[PANEL] security.txt written: ${v.out} (publish at ${new URL(v.site).origin}/.well-known/security.txt)`);
  return EXIT.OK;
}

function cmdNotice(v) {
  writeOut(v.out, panel.securityTxt.buildNoticeSnippet({ site: v.site, authority: v.authority }));
  console.log(`[PANEL] notice snippet written: ${v.out}`);
  return EXIT.OK;
}

const RUN = { build: cmdBuild, securitytxt: cmdSecurityTxt, notice: cmdNotice };

/**
 * @param {string[]} args arguments after "panel"
 * @param {{now?: number|Function}} [hooks] test clock only (not a flag)
 */
function runPanel(args, hooks = {}) {
  const sub = args[0];
  if (sub === undefined || sub === 'help' || sub === '--help' || sub === '-h') {
    (sub === undefined ? process.stderr : process.stdout).write(USAGE + '\n');
    return sub === undefined ? err('Missing panel subcommand.') : EXIT.OK;
  }
  if (!RUN[sub]) return err(`Unknown panel subcommand: "${sub}".`);
  const p = parsePanelArgs(sub, args.slice(1));
  if (p.help) { process.stdout.write(USAGE + '\n'); return EXIT.OK; }
  if (p.errors.length) { for (const e of p.errors) console.error(`[CLI ERROR] ${e}`); return EXIT.CLI; }
  try {
    return RUN[sub](p.v, hooks.now);
  } catch (e) {
    return err(e && e.message ? e.message : String(e));
  }
}

module.exports = { runPanel, parsePanelArgs, PANEL_USAGE: USAGE };
