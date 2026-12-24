'use strict';
const ownerId = '238069192';
const day = 86400000;

function approved(sha, env) {
  return typeof sha === 'string' && /^[a-f0-9]{40}$/.test(sha) &&
    env.GITHUB_REPOSITORY === 'pantojadiegooo/castle-gate' &&
    env.GITHUB_REF === 'refs/heads/main' &&
    env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
    env.GITHUB_ACTOR_ID === ownerId && env.GITHUB_RUN_ATTEMPT === '1' &&
    env.APPROVED_SHA === sha;
}

function current(check, sha, core, appId, now = Date.now()) {
  const age = now - Date.parse(check?.completed_at);
  return check?.head_sha === sha && check.name === 'Castle Gate Central / C4' &&
    String(check.app?.id) === appId && check.external_id === core + ':' + sha &&
    check.status === 'completed' && ['success','failure'].includes(check.conclusion) &&
    age >= 0 && age < day;
}

module.exports = {approved, current};
