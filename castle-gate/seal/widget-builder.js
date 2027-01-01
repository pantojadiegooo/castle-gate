/**
 * Castle Gate Seal — builds the embeddable widget with the authority origin and key pinned.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { SealError, normalizeOrigin, loadPublicKeyPem, keyIdOf, rawPublicKeyB64Url, escapeHtml } = require('./common');
const { GUARDIAN_PATHS, guardianSvg } = require('../brand/guardian');

const TEMPLATE_PATH = path.join(__dirname, 'widget', 'seal.js');
const SVG_PATH = path.join(__dirname, 'widget', 'seal.svg');

const STYLES = Object.freeze(['default', 'guardian']);

function buildWidgetSource({ authorityOrigin, authorityPublicKeyPem, style = 'default' }) {
  if (!STYLES.includes(style)) throw new SealError(`Unknown widget style "${style}" (expected ${STYLES.join(' | ')}).`, 'INPUT');
  const origin = normalizeOrigin(authorityOrigin);
  const pub = loadPublicKeyPem(authorityPublicKeyPem);
  const template = fs.readFileSync(TEMPLATE_PATH, 'utf8');
  const subs = {
    __CASTLE_SEAL_AUTHORITY__: origin,
    __CASTLE_SEAL_KEY__: rawPublicKeyB64Url(pub),
    __CASTLE_SEAL_KEY_ID__: keyIdOf(pub),
    __CASTLE_SEAL_VARIANT__: style,
    __CASTLE_SEAL_GUARDIAN__: style === 'guardian' ? GUARDIAN_PATHS.map(p => ({ kind: p.kind, d: p.d })) : []
  };
  let out = template;
  for (const [k, v] of Object.entries(subs)) {
    const needle = `'${k}'`;
    if (out.split(needle).length !== 2) throw new SealError(`Widget template must contain ${needle} exactly once.`, 'TEMPLATE');
    out = out.replace(needle, JSON.stringify(v).replace(/"/g, "'"));
  }
  return { source: out, authority: origin, key_id: subs.__CASTLE_SEAL_KEY_ID__, style };
}

/** Writes seal.js, seal.svg and embed.html (snippet with Subresource Integrity) to outDir. */
function writeWidget({ authorityOrigin, authorityPublicKeyPem, outDir, style = 'default' }) {
  const built = buildWidgetSource({ authorityOrigin, authorityPublicKeyPem, style });
  fs.mkdirSync(outDir, { recursive: true });
  const jsPath = path.join(outDir, 'seal.js');
  fs.writeFileSync(jsPath, built.source);
  fs.copyFileSync(SVG_PATH, path.join(outDir, 'seal.svg'));
  const extra = [];
  if (style === 'guardian') {
    const g = path.join(outDir, 'guardian.svg');
    fs.writeFileSync(g, guardianSvg({ size: 64, background: true, standalone: true }));
    extra.push(g);
  }
  const sri = 'sha384-' + crypto.createHash('sha384').update(built.source).digest('base64');
  const snippet = [
    '<!-- Castle Gate: sello verificable. Solo funciona en el dominio para el que fue emitido. -->',
    '<div data-castle-seal></div>',
    `<script src="${escapeHtml(built.authority)}/v1/seal.js" integrity="${sri}" crossorigin="anonymous" defer></script>`,
    ''
  ].join('\n');
  fs.writeFileSync(path.join(outDir, 'embed.html'), snippet);
  return { ...built, files: [jsPath, path.join(outDir, 'seal.svg'), path.join(outDir, 'embed.html')].concat(extra), sri };
}

module.exports = { buildWidgetSource, writeWidget, TEMPLATE_PATH, STYLES };
