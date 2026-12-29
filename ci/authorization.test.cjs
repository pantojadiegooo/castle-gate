'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {ownerDispatch,approvalMessage,approved,current}=require('./authorization.cjs');
const sha='a'.repeat(40), core='b'.repeat(40);
const dispatch={GITHUB_REPOSITORY:'pantojadiegooo/castle-gate',GITHUB_REF:'refs/heads/main',
  GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_ACTOR_ID:'238069192',GITHUB_RUN_ATTEMPT:'1',APPROVED_SHA:sha};

test('only the first attempt of an owner dispatch may request approval',()=>{
  assert.ok(ownerDispatch(sha,dispatch));
  for(const key of Object.keys(dispatch)) assert.equal(ownerDispatch(sha,{...dispatch,[key]:'other'}),false);
  assert.equal(ownerDispatch(core,dispatch),false);
  assert.equal(ownerDispatch(undefined,{}),false);
});

test('owner dispatch alone cannot approve; verify the separate signature and exact digest',()=>{
  const now=Date.UTC(2026,0,1);
  const expires=now/1000+600;
  const manifest='c'.repeat(64), nonce='d'.repeat(32);
  const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
  const signature=crypto.sign(null,approvalMessage(sha,core,manifest,expires,nonce),privateKey).toString('base64url');
  const env={...dispatch,APPROVER_PUBLIC_KEY:publicKey.export({type:'spki',format:'pem'}),
    APPROVAL_PROOF:[expires,nonce,manifest,signature].join('.')};
  assert.equal(approved(sha,core,manifest,dispatch,now),null);
  assert.equal(approved(sha,core,manifest,env,now).nonce,nonce);
  assert.equal(approved(sha,'e'.repeat(40),manifest,env,now),null);
  assert.equal(approved(sha,core,'e'.repeat(64),env,now),null);
  assert.equal(approved(sha,core,manifest,env,expires*1000),null);
  assert.equal(approved(sha,core,manifest,env,now-3600000),null);
  for(const patch of [{APPROVER_PUBLIC_KEY:''},{APPROVAL_PROOF:''},{APPROVAL_PROOF:env.APPROVAL_PROOF.replace(nonce,'e'.repeat(32))},
    {APPROVAL_PROOF:env.APPROVAL_PROOF.replace(signature,'A'.repeat(86))},{GITHUB_RUN_ATTEMPT:'2'}])
    assert.equal(approved(sha,core,manifest,{...env,...patch},now),null);
});
test('a scheduled evaluation rechecks stale, incomplete or unrelated decisions',()=>{
  const now=Date.now();
  const c={head_sha:sha,name:'Castle Gate Central / C4',app:{id:6263707},external_id:core+':'+sha,
    status:'completed',conclusion:'success',completed_at:new Date(now).toISOString(),
    output:{summary:'Approval expires: '+(Math.floor(now/1000)+60)+'. KMS receipt SHA-256: '+'e'.repeat(64)}};
  const ok=x=>current(x,sha,core,'6263707',now);
  assert.ok(ok(c));
  for(const patch of [{head_sha:core},{app:null},{external_id:'old'},{status:'queued'},
    {output:null},{output:{summary:'Approval expires: '+Math.floor(now/1000)+'. KMS receipt SHA-256: '+'e'.repeat(64)}},
    {conclusion:'skipped'},{completed_at:'bad'},{completed_at:new Date(now-86400000).toISOString()},
    {completed_at:new Date(now+1).toISOString()}]) assert.equal(ok({...c,...patch}),false);
  assert.ok(ok({...c,conclusion:'failure',output:null}));
});
