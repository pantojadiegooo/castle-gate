/**
 * Castle Gate Seal — "Protegido por Castle Gate" verifiable trust seal.
 *
 * Why a copied seal does not work:
 *   - the badge is not an image: it is drawn by seal.js only after the browser verifies, with
 *     WebCrypto and the authority key pinned inside the script, a statement fetched from the
 *     authority origin for the page's own host;
 *   - the statement is bound to one exact https origin (location.origin must match), so the same
 *     script on another domain fetches nothing valid for that domain and shows "No verificado";
 *   - statements live at most 48 h and are re-issued only from verified inputs (release
 *     certificate + signed monitor state), so a site that stops passing loses the seal by itself;
 *   - every statement is publicly logged (hash chain + signed head) with a per-origin sequence.
 */

'use strict';

const common = require('./common');
const statement = require('./statement');
const transparencyLog = require('./transparency-log');
const monitorState = require('./monitor-state');
const envelope = require('./envelope');
const widget = require('./widget-builder');
const page = require('./verification-page');

module.exports = {
  ...common,
  ...statement,
  transparencyLog,
  monitorState,
  envelope,
  widget,
  page
};
