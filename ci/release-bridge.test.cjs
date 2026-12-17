'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const {auditVerdict,certificateVerdict,candidateShas,reportVerdict}=require('./release-bridge.cjs');
const a='a'.repeat(40),b='b'.repeat(40),c='c'.repeat(40);
const clean={metadata:{vulnerabilities:{critical:0,high:0,moderate:0,low:0,info:0,total:0}}};
test('audit fails closed on absent, malformed, inconsistent, high or critical evidence',()=>{
  for(const x of [undefined,{}, {error:'ENOAUDIT'}, {metadata:{vulnerabilities:{critical:0,high:0}}}, {metadata:{vulnerabilities:{critical:0,high:0,moderate:1,low:0,info:0,total:0}}}, {metadata:{vulnerabilities:{critical:1,high:0,moderate:0,low:0,info:0,total:1}}}, {metadata:{vulnerabilities:{critical:0,high:1,moderate:0,low:0,info:0,total:1}}}]) assert.equal(auditVerdict(x).pass,false);
  assert.equal(auditVerdict(clean).pass,true);
});
test('only exact C4 certificate with production scope, cleared breakers and signing can authorize',()=>{
  const cert={authorization_status:'AUTHORIZED_FOR_RELEASE',target_system:{commit_sha:a,name:'pantojadiegooo/servicios-castillo',environment:'production'},governance:{gate_level:'C4'},metrics_summary:{gate_breakers_status:'CLEARED'},integrity:{pki_signature_extension:{enabled:true,algorithm:'ed25519'}}};
  assert.equal(certificateVerdict(cert,a),true);
  assert.equal(certificateVerdict(cert,b),false);
  assert.equal(certificateVerdict({...cert,governance:{gate_level:'C1'}},a),false);
  assert.equal(certificateVerdict({...cert,authorization_status:'BLOCKED'},a),false);
  assert.equal(certificateVerdict({...cert,integrity:{}},a),false);
});
test('check report rejects stale SHA, stale engine version, missing audit and missing certificate',()=>{
  const r={schema:1,commit:a,core:b,policy:'C4',conclusion:'success',certificateDigest:'a'.repeat(64),dependencyAudit:{critical:0,high:0}};
  assert.equal(reportVerdict(r,a,b),true);
  for(const x of [undefined,{...r,core:c},{...r,commit:c},{...r,policy:'C1'},{...r,certificateDigest:null},{...r,dependencyAudit:{}},{...r,conclusion:'failure'}]) assert.equal(Boolean(reportVerdict(x,a,b)),false);
});
test('discover exact main, open PR head and merge only; reject invalid SHA',()=>{
  assert.deepEqual(candidateShas(a,[{state:'open',base:{ref:'main'},head:{sha:b},merge_commit_sha:c},{state:'closed',base:{ref:'main'},head:{sha:'d'.repeat(40)}}]),[a,b,c]);
  assert.throws(()=>candidateShas('bad',[]));
});
