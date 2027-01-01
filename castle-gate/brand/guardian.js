/**
 * Castle Gate — "Guardia dragón": the original dragon-guard mark.
 *
 * An original, hand-written geometric design (no existing logo, character or brand imagery):
 * a heater shield, and a front-facing, angular dragon head whose back-swept horns break out of
 * it — cheek blades, a crest chevron, lowered brows over glowing slit eyes, flared nostrils and two
 * long fangs. Gold (#c9a227) on
 * black. It is drawn from the path list below so the SVG file, the seal widget (which cannot load
 * files) and the HTML pages all render exactly the same mark.
 *
 * Accessibility: role="img" + <title>/<desc> referenced by aria-labelledby; decorative uses pass
 * { decorative: true } (aria-hidden, no title).
 */

'use strict';

const GOLD = '#c9a227';
const VIEWBOX = '0 0 64 64';

/** kind: "stroke" (outline), "fill" (solid gold), "shield" (outer shield, thicker). */
const GUARDIAN_PATHS = Object.freeze([
  { kind: 'shield', d: 'M32 3 56 11V30C56 44.5 46.5 55.5 32 61 17.5 55.5 8 44.5 8 30V11Z' },
  { kind: 'fill', d: 'M25 19.5 9.5 4.5 21.5 23.5Z' },
  { kind: 'fill', d: 'M39 19.5 54.5 4.5 42.5 23.5Z' },
  { kind: 'stroke', d: 'M32 16.5 39 18.5 45 24 44 31 40.5 36 40 44.5 37.5 49.5H26.5L24 44.5 23.5 36 20 31 19 24 25 18.5Z' },
  { kind: 'stroke', d: 'M19.5 26.5 12 29.5 20.5 31M21.5 33 14.5 38.5 23.5 36.5' },
  { kind: 'stroke', d: 'M44.5 26.5 52 29.5 43.5 31M42.5 33 49.5 38.5 40.5 36.5' },
  { kind: 'stroke', d: 'M28.5 21.5 32 24 35.5 21.5' },
  { kind: 'stroke', d: 'M22.5 25.5 30.5 29.3M41.5 25.5 33.5 29.3' },
  { kind: 'fill', d: 'M23.8 29.2 30.6 31 25.2 33.8Z' },
  { kind: 'fill', d: 'M40.2 29.2 33.4 31 38.8 33.8Z' },
  { kind: 'stroke', d: 'M32 32.5V40.5' },
  { kind: 'fill', d: 'M27.4 42.6 30.8 44.2 27.9 46Z' },
  { kind: 'fill', d: 'M36.6 42.6 33.2 44.2 36.1 46Z' },
  { kind: 'fill', d: 'M27.2 49.5 29.2 57 30.8 49.5Z' },
  { kind: 'fill', d: 'M36.8 49.5 34.8 57 33.2 49.5Z' }
]);

const STROKE_WIDTH = { shield: 2.6, stroke: 1.9 };

function escapeXml(v) {
  return String(v === undefined || v === null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function pathElement(p, color) {
  if (p.kind === 'fill') return `<path d="${p.d}" fill="${color}"/>`;
  return `<path d="${p.d}" fill="none" stroke="${color}" stroke-width="${STROKE_WIDTH[p.kind]}" stroke-linecap="round" stroke-linejoin="round"/>`;
}

/**
 * @param {{size?: number, title?: string, desc?: string, idPrefix?: string, background?: boolean,
 *          color?: string, decorative?: boolean, className?: string, standalone?: boolean}} o
 */
function guardianSvg(o = {}) {
  const size = Number.isInteger(o.size) && o.size > 0 && o.size <= 1024 ? o.size : 64;
  const color = /^#[0-9a-f]{6}$/i.test(o.color || '') ? o.color : GOLD;
  const id = /^[a-z][a-z0-9-]{0,40}$/i.test(o.idPrefix || '') ? o.idPrefix : 'cg-guardian';
  const title = o.title || 'Guardia dragón de Castle Gate';
  const desc = o.desc || 'Escudo dorado con una cabeza de dragón vigilante: sitio protegido y vigilado por Castle Gate.';
  const cls = o.className && /^[a-z][a-z0-9 _-]{0,60}$/i.test(o.className) ? ` class="${o.className}"` : '';
  const head = o.decorative
    ? `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${VIEWBOX}" width="${size}" height="${size}"${cls} aria-hidden="true" focusable="false">`
    : `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${VIEWBOX}" width="${size}" height="${size}"${cls} role="img" aria-labelledby="${id}-t ${id}-d" focusable="false"><title id="${id}-t">${escapeXml(title)}</title><desc id="${id}-d">${escapeXml(desc)}</desc>`;
  const bg = o.background ? '<rect width="64" height="64" rx="14" fill="#000"/>' : '';
  const body = GUARDIAN_PATHS.map(p => pathElement(p, color)).join('');
  const svg = `${head}${bg}<g>${body}</g></svg>`;
  return o.standalone ? `<?xml version="1.0" encoding="UTF-8"?>\n${svg}\n` : svg;
}

module.exports = { GOLD, VIEWBOX, GUARDIAN_PATHS, STROKE_WIDTH, guardianSvg, escapeXml };
