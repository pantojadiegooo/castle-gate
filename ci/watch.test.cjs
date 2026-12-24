'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {rulesOK,authorized}=require('./watch.cjs');
test('require both pinned check providers for rules and deployment monitoring',()=>{
  const sha='a'.repeat(40),core='b'.repeat(40);
  const checks=['Castle Gate Central / C4','CQS v1.1 Policy Evaluation'].map((name,i)=>({
    name,app:{id:i?15368:6263707},head_sha:sha,external_id:core+':'+sha,status:'completed',
    conclusion:'success',completed_at:new Date().toISOString()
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
