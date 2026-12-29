/**
 * Castle Hunter — small, hand-written signature list for outdated client-side libraries.
 *
 * Written for Castle Gate from the vendors' own release notes and the public CVE / GitHub advisory
 * records cited on each entry. Retire.js (https://github.com/RetireJS/retire.js, Apache-2.0) is the
 * reference tool for this job and was used only as a cross-check of which libraries matter; no
 * Retire.js data file, regular expression or text was copied. The list is deliberately short:
 * a match is a lead with its evidence (banner or URL + version), to be confirmed against the
 * advisory before acting. Ranges are [introduced, fixed).
 */

'use strict';

const semver = require('../monitor/semver');

const LIBRARIES = Object.freeze([
  {
    library: 'jquery',
    banners: [/\/\*!?\s*jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/, /jquery[.-](\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js/i, /\/jquery\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [{ below: '3.5.0', severity: 'MEDIUM', advisories: ['CVE-2020-11022', 'CVE-2020-11023'], note: 'XSS through htmlPrefilter when passing untrusted HTML to DOM manipulation methods' }]
  },
  {
    library: 'jquery-ui',
    banners: [/jQuery UI - v(\d+\.\d+\.\d+)/, /jquery-ui[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /\/jqueryui\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [{ below: '1.13.0', severity: 'MEDIUM', advisories: ['CVE-2021-41182', 'CVE-2021-41183', 'CVE-2021-41184'], note: 'XSS through untrusted option values (altField, *Text options, of)' }]
  },
  {
    library: 'bootstrap',
    banners: [/Bootstrap v(\d+\.\d+\.\d+) \(/, /bootstrap[.-](\d+\.\d+\.\d+)(?:\.bundle)?(?:\.min)?\.js/i, /\/bootstrap\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [
      { below: '3.4.1', severity: 'MEDIUM', advisories: ['CVE-2019-8331', 'CVE-2018-14040', 'CVE-2018-14042'], note: 'XSS in tooltip/popover data-template, collapse data-parent, affix data-target' },
      { from: '4.0.0', below: '4.3.1', severity: 'MEDIUM', advisories: ['CVE-2019-8331'], note: 'XSS in tooltip/popover data-template' }
    ]
  },
  {
    library: 'angularjs',
    banners: [/AngularJS v(1\.\d+\.\d+)/, /angular[.-](1\.\d+\.\d+)(?:\.min)?\.js/i, /\/angular\.js\/(1\.\d+\.\d+)\//i],
    vulnerable: [{ from: '1.0.0', below: '2.0.0', severity: 'MEDIUM', advisories: ['EOL 2021-12-31', 'CVE-2022-25869', 'CVE-2023-26116'], note: 'AngularJS 1.x is end-of-life: known XSS/ReDoS issues will not be fixed upstream' }]
  },
  {
    library: 'lodash',
    banners: [/@license\s+Lodash\s+(?:<https:\/\/lodash\.com\/>\s+)?(?:lodash\.com\/license\s+)?[^\n]*?(\d+\.\d+\.\d+)/i, /var VERSION\s*=\s*'(\d+\.\d+\.\d+)';[\s\S]{0,400}lodash/i, /lodash[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /\/lodash\.js\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [{ below: '4.17.21', severity: 'MEDIUM', advisories: ['CVE-2021-23337', 'CVE-2020-8203'], note: 'command injection through _.template; prototype pollution in zipObjectDeep' }]
  },
  {
    library: 'moment',
    banners: [/\/\/! version : (\d+\.\d+\.\d+)[\s\S]{0,200}momentjs/i, /moment[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /\/moment\.js\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [{ below: '2.29.4', severity: 'LOW', advisories: ['CVE-2022-31129'], note: 'inefficient RFC 2822 date parsing (ReDoS) with user-controlled input' }]
  },
  {
    library: 'handlebars',
    banners: [/Handlebars\.VERSION\s*=\s*"(\d+\.\d+\.\d+)"|handlebars v(\d+\.\d+\.\d+)/i, /handlebars[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /\/handlebars\.js\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [{ below: '4.7.7', severity: 'MEDIUM', advisories: ['CVE-2021-23369', 'CVE-2021-23383'], note: 'code execution when compiling untrusted templates; prototype pollution' }]
  },
  {
    library: 'dompurify',
    banners: [/@license DOMPurify (\d+\.\d+\.\d+)/i, /purify[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /\/dompurify\/(\d+\.\d+\.\d+)\//i],
    vulnerable: [
      { below: '2.5.4', severity: 'MEDIUM', advisories: ['CVE-2024-45801'], note: 'sanitizer bypass (nesting depth / prototype pollution)' },
      { from: '3.0.0', below: '3.1.3', severity: 'MEDIUM', advisories: ['CVE-2024-45801'], note: 'sanitizer bypass (nesting depth / prototype pollution)' }
    ]
  },
  {
    library: 'vue',
    banners: [/Vue\.js v(2\.\d+\.\d+)/, /vue[.-](2\.\d+\.\d+)(?:\.min)?\.js/i, /\/vue\/(2\.\d+\.\d+)\//i],
    vulnerable: [{ from: '2.0.0', below: '3.0.0', severity: 'LOW', advisories: ['EOL 2023-12-31', 'CVE-2024-6783'], note: 'Vue 2 is end-of-life; template-compiler XSS is not fixed upstream' }]
  }
]);

function inRange(version, r) {
  try {
    if (r.from && semver.compare(version, r.from) < 0) return false;
    return semver.compare(version, r.below) < 0;
  } catch (e) { return false; }
}

/**
 * @param {string} text script source (or URL)
 * @param {'banner'|'url'} where
 * @returns {Array<{library, version, severity, advisories, note, matched_in}>}
 */
function detectLibraries(text, where) {
  const out = [];
  const s = String(text || '').slice(0, 1024 * 1024);
  for (const lib of LIBRARIES) {
    let version = null;
    for (const re of lib.banners) { const m = re.exec(s); if (m) { version = m.slice(1).find(Boolean); break; } }
    if (!version || !semver.valid(version)) continue;
    const hit = lib.vulnerable.find(r => inRange(version, r));
    out.push({ library: lib.library, version, vulnerable: !!hit, fixed_in: hit && !/^EOL/.test(hit.advisories[0]) ? hit.below : null, severity: hit ? hit.severity : null, advisories: hit ? hit.advisories : [], note: hit ? hit.note : null, matched_in: where });
  }
  return out;
}

module.exports = { LIBRARIES, detectLibraries };
