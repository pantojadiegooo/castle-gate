'use strict';
const fs=require('node:fs');
const {execFileSync}=require('node:child_process');
const {current}=require('./authorization.cjs');
const required=[['Castle Gate Central / C4',6263707],['CQS v1.1 Policy Evaluation',15368]];
function rulesOK(rules) {
  return ['deletion','non_fast_forward','pull_request'].every(type=>rules.some(r=>r.type===type)) &&
    rules.some(r=>r.type==='required_status_checks' && r.parameters?.strict_required_status_checks_policy===true &&
      required.every(([name,id])=>r.parameters.required_status_checks?.some(c=>c.context===name && c.integration_id===id)));
}
function authorized(checks,sha,core) {
  return required.every(([name,id])=>{
    const check=checks.find(c=>c.name===name && c.app?.id===id && c.head_sha===sha);
    return check?.status==='completed' && check.conclusion==='success' &&
      (id===15368 || current(check,sha,core,String(id)));
  });
}
function recoveryCandidate(older,currentSha,core,read) {
  for(const d of older) {
    if(!Number.isSafeInteger(d.id)||!/^[a-f0-9]{40}$/.test(d.sha)||d.sha===currentSha) continue;
    const states=read('deployments/'+d.id+'/statuses?per_page=10');
    const last=states.find(entry=>entry.state!=='inactive');
    if(last?.state!=='success') continue;
    const checks=read('commits/'+d.sha+'/check-runs?filter=latest&per_page=100').check_runs;
    if(authorized(checks,d.sha,core)) return d.sha;
  }
  return null;
}
function api(repo,path) {
  return JSON.parse(execFileSync('gh',['api','repos/pantojadiegooo/'+repo+'/'+path],
    {encoding:'utf8',timeout:20000}));
}
function monitor() {
  const read=path=>api('servicios-castillo',path);
  const core=process.env.GITHUB_SHA;
  let problems=0;
  function record(label,pass) {
    if (!pass) { problems++; console.log('::error::'+label); }
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,'| '+label+' | '+(pass?'OK':'REVISAR')+' |\n');
  }
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,'## Control de producción\n\n| Control | Estado |\n|---|---|\n');
  const rules=read('rules/branches/main');
  record('Reglas obligatorias de Grupo Castillo',rulesOK(rules));
  record('Revisión independiente exigida para main del sitio',rules.some(rule=>rule.type==='pull_request' &&
    Number.isSafeInteger(rule.parameters?.required_approving_review_count) &&
    rule.parameters.required_approving_review_count>0 && rule.parameters.require_last_push_approval===true));
  record('Protección de main en Castle Gate',api('castle-gate','branches/main').protected===true);
  const merged=api('castle-gate','commits/'+core+'/pulls');
  record('Cambio de motor integrado mediante PR',merged.some(p=>p.merged_at && p.base.ref==='main' && p.merge_commit_sha===core));
  for (const project of ['servicios-castillo','servicios-castillo-main']) {
    const environment=encodeURIComponent('Production – '+project);
    const deployments=read('deployments?per_page=30&environment='+environment);
    let found=false;
    for(const d of deployments.slice(0,10)) {
      if(!Number.isSafeInteger(d.id)||!/^[a-f0-9]{40}$/.test(d.sha)) throw Error('Invalid deployment metadata');
      const [last]=read('deployments/'+d.id+'/statuses?per_page=1');
      if(last?.state!=='success') continue;
      found=true;
      const checks=read('commits/'+d.sha+'/check-runs?filter=latest&per_page=100').check_runs;
      const ok=authorized(checks,d.sha,core);
      record(project+' · '+d.sha+' · C4 vigente y CQS',ok);
      if(!ok) {
        const candidate=recoveryCandidate(deployments.slice(deployments.indexOf(d)+1,10),d.sha,core,read);
        fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,'| '+project+' · posible restauración para revisión | '+
          (candidate || 'Sin versión anterior autorizada')+' |\n');
      }
      break;
    }
    if(!found) record(project+' · sin producción exitosa verificable entre los últimos 10 registros',false);
  }
  if(problems) process.exitCode=1;
}
if(require.main===module) monitor();
module.exports={rulesOK,authorized,recoveryCandidate};
