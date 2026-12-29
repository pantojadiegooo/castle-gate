/**
 * Castle Shield — runtime protection for client sites (honeypots, automatic expiring blocks,
 * bot / brute-force / credential-stuffing detection). See docs/SHIELD.md.
 * Default mode is "monitor" (dry run): nothing is enforced until the operator switches to "enforce",
 * and nothing is ever applied to a hosting platform by Castle Gate itself.
 */

'use strict';

module.exports = {
  engine: require('./engine'),
  signals: require('./signals'),
  ip: require('./ip'),
  events: require('./events'),
  responder: require('./responder'),
  middleware: require('./middleware-gen'),
  firewall: require('./firewall-rules'),
  node: require('./node-adapter')
};
