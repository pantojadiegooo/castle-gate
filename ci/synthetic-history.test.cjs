'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {execFileSync}=require('node:child_process');
const {GitHistoryProbe,classifyHistoricalTest}=require('../castle-gate/analyzers/git-history-probe');
const {SecurityProbe}=require('../castle-gate/analyzers/security-probe');
const commit='3d612373733a596be8d3a04db88079b31c7522a0';
const file='test/fixtures/fail-project/src/config.js';
const rule='AWS Access Key ID';
const sample='  accessKeyId: "AKIA'+'IOSFODNN7EXAMPLE",';

test('classification binds exact reviewed line, commit, file and rule',()=>{
  assert.ok(classifyHistoricalTest(commit,file,rule,sample));
  assert.equal(classifyHistoricalTest('a'.repeat(40),file,rule,sample),undefined);
  assert.equal(classifyHistoricalTest(commit,'src/config.js',rule,sample),undefined);
  assert.equal(classifyHistoricalTest(commit,file,'other',sample),undefined);
  assert.equal(classifyHistoricalTest(commit,file,rule,sample+' '),undefined);
  assert.equal(classifyHistoricalTest(commit,file,rule,sample+sample),undefined);
});
test('same documented test value reintroduced under the same path still blocks both probes',t=>{
  const root=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'history-test-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const git=(...args)=>execFileSync('git',args,{cwd:root,stdio:'ignore'});
  git('init','-q');
  fs.mkdirSync(path.dirname(path.join(root,file)),{recursive:true});
  fs.writeFileSync(path.join(root,file),sample+'\n');
  git('add','--',file);
  git('-c','user.name=Test','-c','user.email=test@example.invalid','-c','commit.gpgsign=false','commit','-m','negative fixture');
  const current=new SecurityProbe().analyze(root);
  assert.equal(current.gate_evidence['GB-01'],true);
  fs.unlinkSync(path.join(root,file));
  const history=new GitHistoryProbe().analyze(root);
  assert.equal(history.gate_evidence['GB-02'],true);
  assert.equal(history.controls['SEC-05.1'].status,'FAIL');
  assert.equal(history.findings.reviewed_test_data.length,0);
});
