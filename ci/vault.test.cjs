'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {config,writeReceipt}=require('./vault.cjs');
const settings={VAULT_MODE:'required',VAULT_KEY:'arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111',
  VAULT_ROLE:'arn:aws:iam::123456789012:role/audit',VAULT_BUCKET:'example-audit'};
test('vault requires complete settings and matching AWS account',()=>{
  assert.equal(config({}),null);
  for(const k of Object.keys(settings)) assert.throws(()=>config({...settings,[k]:''}));
  assert.throws(()=>config({...settings,VAULT_ROLE:'arn:aws:iam::111111111111:role/audit'}));
});
test('require KMS verification, a unique immutable version and confirmed retention',t=>{
  const dir=fs.mkdtempSync(require('node:os').tmpdir()+'/vault-test-');
  t.after(()=>fs.rmSync(dir,{force:true,recursive:true}));
  const cfg=config(settings);
  const run=fail=>writeReceipt({commit:'a'.repeat(40),run:'1',attempt:'1'},cfg,dir,(_,op,...args)=>{
    if(op===fail) return {};
    if(op==='sign') return {KeyId:cfg.key,SigningAlgorithm:'ECDSA_SHA_256',Signature:'YQ=='};
    if(op==='verify') return {SignatureValid:true};
    if(op==='put-object') {
      assert.equal(args[args.indexOf('--if-none-match')+1],'*');
      return {VersionId:'one',ChecksumSHA256:args[args.indexOf('--checksum-sha256')+1]};
    }
    return {Retention:{Mode:'COMPLIANCE',RetainUntilDate:'2030-01-01T00:00:00Z'}};
  },Date.UTC(2026,0,1));
  assert.match(run(),/^[a-f0-9]{64}$/);
  for(const op of ['sign','verify','put-object','get-object-retention']) assert.throws(()=>run(op));
});
