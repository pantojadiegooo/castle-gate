/**
 * Castle Gate client panel — per-client static dashboard ("su sitio, su sello y sus reportes"),
 * plus the security.txt generator and the "Sitio vigilado por Castle Gate" notice. See docs/PANEL.md.
 */

'use strict';

const build = require('./build');
const render = require('./render');
const securityTxt = require('./securitytxt');
const { explainAlert } = require('./explain');

module.exports = { ...build, render, securityTxt, explainAlert };
