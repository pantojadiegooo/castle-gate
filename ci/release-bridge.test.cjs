'use strict';
const assert=require('node:assert/strict');
const {test}=require('node:test');
const {auditVerdict,certificateVerdict,candidateShas,reportVerdict,publicationAllowed}=require('./release-bridge.cjs');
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
  process.env.GITHUB_RUN_ID='123';
  process.env.GITHUB_RUN_ATTEMPT='2';
  const r={schema:2,run:'123',attempt:'2',commit:a,core:b,policy:'C4',conclusion:'success',certificateDigest:'a'.repeat(64),dependencyAudit:{critical:0,high:0}};
  assert.equal(reportVerdict(r,a,b),true);
  for(const x of [undefined,{...r,run:'122'},{...r,attempt:'1'},{...r,core:c},{...r,commit:c},{...r,policy:'C1'},{...r,certificateDigest:null},{...r,dependencyAudit:{}},{...r,conclusion:'failure'}]) assert.equal(Boolean(reportVerdict(x,a,b)),false);
});
test('discover exact main, open PR head and merge only; reject invalid SHA',()=>{
  assert.deepEqual(candidateShas(a,[{state:'open',base:{ref:'main'},head:{sha:b},merge_commit_sha:c},{state:'closed',base:{ref:'main'},head:{sha:'d'.repeat(40)}}]),[a,b,c]);
  assert.throws(()=>candidateShas('bad',[]));
});
test('a successful check requires current approval, full local evidence and a verified storage receipt',()=>{
  const now=Date.UTC(2026,0,1);
  const approval={expires:now/1000+60};
  const receipt='a'.repeat(64);
  assert.equal(publicationAllowed(true,approval,receipt,now),true);
  assert.equal(publicationAllowed(false,approval,receipt,now),false);
  assert.equal(publicationAllowed(true,null,receipt,now),false);
  assert.equal(publicationAllowed(true,approval,null,now),false);
  assert.equal(publicationAllowed(true,approval,'unverified',now),false);
  assert.equal(publicationAllowed(true,approval,receipt,approval.expires*1000),false);
});

const fs=require('node:fs');
const path=require('node:path');
const {auditConfig,verifyEvidence}=require('./release-bridge.cjs');
function temporary(t) {
  const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'bridge-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return dir;
}
test('npm can load isolated user and global configurations offline',t=>{
  const dir=temporary(t);
  const flags=auditConfig(dir);
  const npmCli=process.env.npm_execpath;
  if(process.platform==='win32' && !npmCli) return t.skip('Use npm run test:bridge on Windows to provide npm_execpath');
  const output=require('node:child_process').execFileSync(npmCli?process.execPath:'npm',
    [...(npmCli?[npmCli]:[]),'config','get','userconfig',...flags,'--offline'],{cwd:dir,encoding:'utf8'});
  assert.equal(output.trim(),path.join(dir,'userconfig.npmrc'));
});
test('publication requires matching signed C4 evidence from this attempt',t=>{
  process.env.GITHUB_RUN_ID='123';
  process.env.GITHUB_RUN_ATTEMPT='2';
  const dir=temporary(t);
  const {privateKey,publicKey}=require('node:crypto').generateKeyPairSync('ed25519');
  const {generateReleaseCertificate,exportReleaseCertificateToFile}=require('../castle-gate/engine/release-authorizer');
  const cert=generateReleaseCertificate({
    gate_decision:{gate_state:'PASSED',gate_level:'C4',gate_level_name:'Production',decision_id:'test'},
    cqs_evaluation_result:{gate_breakers:{status:'CLEARED'}},
    target_system:{name:'pantojadiegooo/servicios-castillo',environment:'production'},
    commit_sha:a,private_key_pem:privateKey.export({type:'pkcs8',format:'pem'})
  });
  const report={schema:2,run:'123',attempt:'2',commit:a,core:b,policy:'C4',conclusion:'success',
    certificateDigest:cert.integrity.certificate_digest,dependencyAudit:{critical:0,high:0}};
  fs.writeFileSync(path.join(dir,'result.json'),JSON.stringify(report));
  assert.equal(verifyEvidence(dir,a,b),false);
  const out=path.join(dir,'castle');
  exportReleaseCertificateToFile(cert,out);
  fs.writeFileSync(path.join(dir,'run-public-key.pem'),publicKey.export({type:'spki',format:'pem'}));
  const provenance=require('./provenance.cjs');
  const manifest=path.join(dir,'site-manifest.json');
  const site=JSON.stringify([{name:'index.html',sha256:'e'.repeat(64)}]);
  fs.writeFileSync(manifest,'[]');
  fs.writeFileSync(path.join(dir,'dependency-delta.json'),'{}');
  assert.equal(verifyEvidence(dir,a,b),false);
  assert.throws(()=>provenance.seal(dir,privateKey),/Invalid build manifest/);
  fs.writeFileSync(manifest,site);
  const evidenceFile=path.join(out,'evidence.json');
  const sbomFile=path.join(out,'sbom-cyclonedx.json');
  assert.throws(()=>provenance.seal(dir,privateKey),/evidence\.json/);
  const sbom={bomFormat:'CycloneDX',components:[]};
  const {canonicalHash}=require('../castle-gate/crypto/canonicalizer');
  const evidence={target_system:{commit_sha:a,environment:'production'},
    assessment:{gate_level:'C4',gate_decision:'PASSED'},artifacts:{sbom_cyclonedx_sha256:canonicalHash(sbom)}};
  fs.writeFileSync(evidenceFile,JSON.stringify(evidence));
  assert.throws(()=>provenance.seal(dir,privateKey),/sbom-cyclonedx\.json/);
  fs.writeFileSync(sbomFile,JSON.stringify({...sbom,components:[{name:'different'}]}));
  assert.throws(()=>provenance.seal(dir,privateKey),/Invalid bound evidence or SBOM/);
  fs.writeFileSync(sbomFile,JSON.stringify(sbom));
  provenance.seal(dir,privateKey);
  assert.equal(verifyEvidence(dir,a,b),true);
  for(const file of [evidenceFile,sbomFile,manifest]) {
    const data=fs.readFileSync(file);
    fs.unlinkSync(file);
    assert.equal(verifyEvidence(dir,a,b),false);
    fs.writeFileSync(file,data);
  }
  fs.appendFileSync(path.join(dir,'dependency-delta.json'),' ');
  assert.equal(verifyEvidence(dir,a,b),false);
  fs.writeFileSync(path.join(dir,'dependency-delta.json'),'{}');
  cert.certificate_id='changed';
  exportReleaseCertificateToFile(cert,out);
  assert.equal(verifyEvidence(dir,a,b),false);
});

test('an unreadable repository cannot pass the history control',t=>{
  const {GitHistoryProbe}=require('../castle-gate/analyzers/git-history-probe');
  const dir=temporary(t);
  fs.mkdirSync(path.join(dir,'.git'));
  const probe=new GitHistoryProbe();
  assert.equal(probe.analyze(dir).controls['SEC-05.1'].status,'FAIL');
  assert.throws(()=>probe.analyze(dir,{maxCommits:-1}),/Invalid history limit/);
});
