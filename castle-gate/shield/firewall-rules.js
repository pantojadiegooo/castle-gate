/**
 * Castle Shield — Vercel Firewall (WAF) custom-rule generator. GENERATES ONLY: nothing here talks to
 * Vercel. The output lists the exact REST calls the owner would approve and run:
 *
 *   PATCH https://api.vercel.com/v1/security/firewall/config?projectId=<PROJECT_ID>&teamId=<TEAM_ID>
 *   Authorization: Bearer <token of a Project administrator / Security role>
 *   body: { "action": "rules.insert", "id": null, "value": { name, description, active, conditionGroup, action } }
 *
 * (request shape per https://vercel.com/docs/rest-api/security/update-firewall-configuration).
 * Rules generated:
 *   1. allowlist bypass        operator allowlist (ip_address "inc") => mitigate "bypass" (first priority)
 *   2. blocklist               active, enforced Castle Shield blocks => "deny" (mode enforce) | "log" (monitor)
 *   3. login rate limit        per login path, POST, fixed window per IP => 429 (enforce) | log (monitor)
 *   4. site rate limit         all non-asset paths, fixed window per IP => 429 (enforce) | log (monitor)
 * Vercel custom rules carry no per-IP expiry, so expiry is enforced by regeneration: every run
 * rebuilds the blocklist rule from the signed state (expired IPs drop out) and the owner re-applies
 * it with "rules.update". Honeypots are NOT firewall rules: the middleware must see those requests.
 */

'use strict';

const { parseIp, parseCidr } = require('./ip');
const { HOST_RE } = require('./events');

const RULES_SCHEMA = 'castle-gate/shield-firewall-rules/v1';
const API = 'https://api.vercel.com/v1/security/firewall/config';
const CHUNK = 100;

function chunk(arr, n) { const out = []; for (let i = 0; i < arr.length; i += n) out.push(arr.slice(i, i + n)); return out; }
const req = (purpose, value) => ({ purpose, method: 'PATCH', url: `${API}?projectId=<PROJECT_ID>&teamId=<TEAM_ID>`, body: { action: 'rules.insert', id: null, value } });
const mitigate = (action, extra) => ({ mitigate: Object.assign({ action, rateLimit: null, redirect: null, actionDuration: null }, extra || {}) });

/**
 * @param {{site, mode, allowlist, blocks: [{ip, expires_at, enforced, reasons}], loginPaths, thresholds, generatedAt}} o
 */
function generateFirewallRules(o) {
  const site = String(o.site || '').toLowerCase();
  if (!HOST_RE.test(site)) throw new Error(`--site must be a host name (got "${o.site}")`);
  const mode = o.mode === 'enforce' ? 'enforce' : 'monitor';
  const enforce = mode === 'enforce';
  const nowMs = Date.parse(o.generatedAt || new Date().toISOString());
  const requests = [];
  const allow = (o.allowlist || []).map(e => (typeof e === 'string' ? e : e.cidr)).map(c => { const p = parseCidr(c); if (!p) throw new Error(`allowlist entry "${c}" is not an IP/CIDR`); return p.canonical.replace(/\/(32|128)$/, ''); });
  for (const [i, part] of chunk(allow, CHUNK).entries()) {
    requests.push(req('allowlist-bypass', {
      name: `castle-shield allowlist ${site}${i ? ` #${i + 1}` : ''}`.slice(0, 160),
      description: 'Operator allowlist: never challenged or denied by Castle Shield rules. Keep this rule FIRST (rules.priority 0).',
      active: true,
      conditionGroup: [{ conditions: [{ type: 'ip_address', op: 'inc', value: part }] }],
      action: mitigate('bypass')
    }));
  }
  // enforce: only enforced blocks; monitor: every non-held block, emitted as a "log" rule so the owner can
  // watch in Vercel what WOULD be denied. Blocks held by the circuit breaker are never exported.
  const blocks = (o.blocks || []).filter(b => !b.held && (enforce ? b.enforced === true : true) && Date.parse(b.expires_at) > nowMs && parseIp(b.ip));
  const blockIps = blocks.map(b => parseIp(b.ip).canonical).sort();
  for (const [i, part] of chunk(blockIps, CHUNK).entries()) {
    const soonest = blocks.filter(b => part.includes(parseIp(b.ip).canonical)).map(b => b.expires_at).sort()[0];
    requests.push(req('blocklist', {
      name: `castle-shield blocklist ${site}${i ? ` #${i + 1}` : ''}`.slice(0, 160),
      description: `Castle Shield blocks (${enforce ? 'deny' : 'log only: monitor mode'}). Regenerate and re-apply: next entry expires ${soonest}.`.slice(0, 256),
      active: true,
      conditionGroup: [{ conditions: [{ type: 'ip_address', op: 'inc', value: part }] }],
      action: mitigate(enforce ? 'deny' : 'log')
    }));
  }
  const th = o.thresholds || {};
  const login = th.loginIp || { block: 20, windowSec: 300 };
  for (const p of o.loginPaths || []) {
    if (typeof p !== 'string' || !p.startsWith('/') || p.length > 256) throw new Error(`login path "${p}" must start with /`);
    requests.push(req('login-rate-limit', {
      name: `castle-shield login rate limit ${p}`.slice(0, 160),
      description: `At most ${login.block} POSTs per ${login.windowSec}s per IP to ${p} (${enforce ? '429' : 'log only'}).`.slice(0, 256),
      active: true,
      conditionGroup: [{ conditions: [{ type: 'path', op: 'eq', value: p }, { type: 'method', op: 'eq', value: 'POST' }] }],
      action: mitigate('rate_limit', { rateLimit: { algo: 'fixed_window', window: login.windowSec, limit: login.block, keys: ['ip'], action: enforce ? 'rate_limit' : 'log' } })
    }));
  }
  const rate = th.rate || { block: 1500, windowSec: 60 };
  requests.push(req('site-rate-limit', {
    name: `castle-shield site rate limit ${site}`.slice(0, 160),
    description: `At most ${rate.block} page/API requests per ${rate.windowSec}s per IP (build assets excluded; ${enforce ? '429' : 'log only'}).`.slice(0, 256),
    active: true,
    conditionGroup: [{ conditions: [{ type: 'path', op: 'pre', value: '/' }, { type: 'path', op: 'pre', neg: true, value: '/_astro/' }, { type: 'path', op: 'pre', neg: true, value: '/_vercel/' }] }],
    action: mitigate('rate_limit', { rateLimit: { algo: 'fixed_window', window: rate.windowSec, limit: rate.block, keys: ['ip'], action: enforce ? 'rate_limit' : 'log' } })
  }));
  return {
    schema: RULES_SCHEMA,
    site,
    mode,
    generated_at: new Date(nowMs).toISOString(),
    applied: false,
    requires_owner_approval: true,
    blocklist: blocks.map(b => ({ ip: parseIp(b.ip).canonical, expires_at: b.expires_at, reasons: b.reasons || [] })),
    apply: {
      endpoint: `PATCH ${API}?projectId=<PROJECT_ID>&teamId=<TEAM_ID>`,
      auth: 'Authorization: Bearer <VERCEL_TOKEN> (Project administrator, Team member or Security role); keep the token out of the repository and shell history.',
      first_time: 'Send each requests[].body as-is (action "rules.insert"). Then GET the same URL and note the rule ids.',
      later_runs: 'For an existing rule send { "action": "rules.update", "id": "<RULE_ID>", "value": <requests[].body.value> } so expired IPs drop out; an empty blocklist means { "action": "rules.remove", "id": "<RULE_ID>", "value": null }.',
      undo: '{ "action": "rules.remove", "id": "<RULE_ID>", "value": null } removes a Castle Shield rule entirely; "castle-gate shield unblock --ip <ip>" removes one IP from the next regeneration.',
      order: 'Put the allowlist bypass rule first: { "action": "rules.priority", "id": "<ALLOWLIST_RULE_ID>", "value": 0 }.',
      test_first: 'Vercel recommends starting a custom rule with the log action and watching live traffic: monitor mode generates exactly that.',
      example_curl: `curl -X PATCH '${API}?projectId=<PROJECT_ID>&teamId=<TEAM_ID>' -H "Authorization: Bearer $VERCEL_TOKEN" -H 'Content-Type: application/json' --data @request-body.json`
    },
    requests
  };
}

module.exports = { RULES_SCHEMA, API, generateFirewallRules };
