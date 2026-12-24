'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {approved,current}=require('./authorization.cjs');
const sha='a'.repeat(40), core='b'.repeat(40);
test('only the owner can explicitly authorize this SHA on main, once per dispatch',()=>{
  const env={GITHUB_REPOSITORY:'pantojadiegooo/castle-gate',GITHUB_REF:'refs/heads/main',
    GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_ACTOR_ID:'238069192',GITHUB_RUN_ATTEMPT:'1',APPROVED_SHA:sha};
  assert.ok(approved(sha,env));
  for(const key of Object.keys(env)) assert.equal(approved(sha,{...env,[key]:'other'}),false);
  assert.equal(approved(core,env),false);
  assert.equal(approved(undefined,{}),false);
});
test('a scheduled evaluation rechecks stale, incomplete or unrelated decisions',()=>{
  const now=Date.now();
  const c={head_sha:sha,name:'Castle Gate Central / C4',app:{id:6263707},external_id:core+':'+sha,
    status:'completed',conclusion:'success',completed_at:new Date(now).toISOString()};
  const ok=x=>current(x,sha,core,'6263707',now);
  assert.ok(ok(c));
  for(const patch of [{head_sha:core},{app:null},{external_id:'old'},{status:'queued'},
    {conclusion:'skipped'},{completed_at:'bad'},{completed_at:new Date(now-86400000).toISOString()},
    {completed_at:new Date(now+1).toISOString()}]) assert.equal(ok({...c,...patch}),false);
});
