'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {rulesOK,authorized}=require('./watch.cjs');
const approvalSummary=()=>({summary:'Approval expires: '+(Math.floor(Date.now()/1000)+60)+
  '. KMS receipt SHA-256: '+'e'.repeat(64)});
test('require both pinned check providers for rules and deployment monitoring',()=>{
  const sha='a'.repeat(40),core='b'.repeat(40);
  const checks=['Castle Gate Central / C4','CQS v1.1 Policy Evaluation'].map((name,i)=>({
    name,app:{id:i?15368:6263707},head_sha:sha,external_id:core+':'+sha,status:'completed',
    conclusion:'success',completed_at:new Date().toISOString(),output:approvalSummary()
  }));
  const rules=['pull_request','non_fast_forward','deletion'].map(type=>({type}));
  rules.push({type:'required_status_checks',parameters:{strict_required_status_checks_policy:true,
    required_status_checks:checks.map(c=>({context:c.name,integration_id:c.app.id}))}});
  assert.ok(rulesOK(rules));
  assert.ok(authorized(checks,sha,core));
  assert.equal(authorized(checks,sha,sha),false);
  checks[1].conclusion='failure';
  assert.equal(authorized(checks,sha,core),false);
  rules[3].parameters.required_status_checks[0].integration_id=null;
  assert.equal(rulesOK(rules),false);
});

test('recovery requires a different successful deployment with both current checks',()=>{
  const {recoveryCandidate}=require('./watch.cjs');
  const sha='c'.repeat(40),core='b'.repeat(40),prior='d'.repeat(40);
  const checks=['Castle Gate Central / C4','CQS v1.1 Policy Evaluation'].map((name,i)=>({
    name,app:{id:i?15368:6263707},head_sha:prior,external_id:core+':'+prior,status:'completed',
    conclusion:'success',completed_at:new Date().toISOString(),output:approvalSummary()
  }));
  const find=state=>recoveryCandidate([{id:1,sha},{id:2,sha:prior}],sha,core,
    p=>p.startsWith('deployments/')?[{state:'inactive'},{state}]:{check_runs:checks});
  assert.equal(find('success'),prior);
  assert.equal(find('failure'),null);
  checks[0].conclusion='failure';
  assert.equal(find('success'),null);
});
