'use strict';
const provenance=require('./provenance.cjs');
const {render}=require('./render.cjs');
const {approved,ownerDispatch,current}=require('./authorization.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const REPO = 'pantojadiegooo/servicios-castillo';
const NAME = 'Castle Gate Central / C4';
const ROOT = path.resolve(__dirname, '..');
const isSha = x => typeof x === 'string' && /^[a-f0-9]{40}$/.test(x);
const validateSha = x => { if (!isSha(x)) throw new Error('Invalid commit SHA'); return x; };
const version = () => validateSha(process.env.GITHUB_SHA);
const apiRoot = 'https://api.github.com';

function auditConfig(dir) {
  return ['userconfig','globalconfig'].map(name => {
    const file=path.join(dir,name+'.npmrc');
    fs.writeFileSync(file,'',{flag:'wx',mode:0o600});
    return '--'+name+'='+file;
  });
}

function auditVerdict(report) {
  const m = report && report.metadata && report.metadata.vulnerabilities;
  if (report?.error || !m || !['critical','high','moderate','low','info','total'].every(k => Number.isSafeInteger(m[k]) && m[k] >= 0))
    return { pass: false, reason: 'Dependency audit missing or invalid' };
  if (m.total !== m.critical + m.high + m.moderate + m.low + m.info)
    return { pass: false, reason: 'Dependency audit totals inconsistent' };
  return { pass: m.critical === 0 && m.high === 0, critical: m.critical, high: m.high, reason: m.critical || m.high ? 'High or critical dependency vulnerabilities' : 'Dependency severity policy passed' };
}

function certificateVerdict(cert, sha) {
  return Boolean(cert && cert.authorization_status === 'AUTHORIZED_FOR_RELEASE' &&
    cert.target_system?.commit_sha === sha && cert.target_system?.name === REPO &&
    cert.target_system?.environment === 'production' && cert.governance?.gate_level === 'C4' &&
    cert.metrics_summary?.gate_breakers_status === 'CLEARED' &&
    cert.integrity?.pki_signature_extension?.enabled === true &&
    cert.integrity?.pki_signature_extension?.algorithm === 'ed25519');
}
function b64(x) { return Buffer.from(JSON.stringify(x)).toString('base64url'); }
function appJwt() {
  const appId = process.env.CASTLE_GATE_APP_ID;
  const key = process.env.CASTLE_GATE_APP_PRIVATE_KEY;
  if (!/^\d+$/.test(appId || '') || !key) throw new Error('Castle Gate GitHub App credentials are not configured');
  const now = Math.floor(Date.now() / 1000);
  const payload = b64({alg:'RS256',typ:'JWT'}) + '.' + b64({iat:now-30,exp:now+540,iss:appId});
  return payload + '.' + crypto.sign('RSA-SHA256', Buffer.from(payload), key).toString('base64url');
}
async function api(endpoint, token, method='GET', body) {
  const r = await fetch(apiRoot + endpoint, {
    method, redirect:'error', headers: { Accept:'application/vnd.github+json', Authorization:'Bearer '+token,
      'X-GitHub-Api-Version':'2022-11-28', 'Content-Type':'application/json',
      'User-Agent':'Castle-Gate-Central' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(20000)
  });
  if (!r.ok) throw new Error('GitHub API rejected '+method+' '+endpoint+' (HTTP '+r.status+')');
  return r.status === 204 ? null : r.json();
}
async function appToken(write=false) {
  const jwt = appJwt();
  const inst = await api('/repos/'+REPO+'/installation', jwt);
  const token = await api('/app/installations/'+inst.id+'/access_tokens', jwt, 'POST', {
    repositories:[REPO.split('/')[1]],
    permissions:{checks:write?'write':'read',contents:'read',...(write?{}:{pull_requests:'read'})}
  });
  if (!token.token) throw new Error('App installation token not issued');
  return token.token;
}
function candidateShas(main, prs) {
  const shas = new Set([validateSha(main)]);
  for (const pr of prs) {
    if (pr.base?.ref !== 'main' || pr.state !== 'open') continue;
    if (isSha(pr.head?.sha)) shas.add(pr.head.sha);
    if (isSha(pr.merge_commit_sha)) shas.add(pr.merge_commit_sha);
  }
  return [...shas];
}
async function discover() {
  const token = await appToken();
  try {
    const main = await api('/repos/'+REPO+'/branches/main',token);
    const prs = await api('/repos/'+REPO+'/pulls?state=open&base=main&per_page=100',token);
    if (!Array.isArray(prs) || prs.length === 100) throw new Error('PR discovery incomplete; manual intervention required');
    const shas = candidateShas(main.commit.sha,prs);
    const requested=process.env.APPROVED_SHA;
    if (requested && (!shas.includes(requested) || !ownerDispatch(requested,process.env)))
      throw new Error('Approval requests require a current candidate and a first-attempt owner dispatch');
    const targets = [];
    for (const sha of shas) {
      if (requested && requested!==sha) continue;
      const checks = await api('/repos/'+REPO+'/commits/'+sha+'/check-runs?check_name='+encodeURIComponent(NAME)+'&app_id='+process.env.CASTLE_GATE_APP_ID+'&filter=latest',token);
      const same = current(checks.check_runs?.[0],sha,version(),process.env.CASTLE_GATE_APP_ID);
      if (!same || process.env.GITHUB_EVENT_NAME === 'workflow_dispatch') targets.push(sha);
    }
    fs.appendFileSync(process.env.GITHUB_OUTPUT, 'targets='+JSON.stringify(targets)+'\nhas_targets='+String(targets.length>0)+'\n');
    console.log('Central C4 checks to evaluate:', targets.length);
  } finally { await api('/installation/token',token,'DELETE'); }
}
function run(cmd,args,options={}) {
  const r=spawnSync(cmd,args,{encoding:'utf8',maxBuffer:16*1024*1024,timeout:120000,...options});
  if (r.error || r.signal || r.status !== 0) throw new Error(cmd+' failed (exit '+r.status+')');
  return r.stdout.trim();
}
function validate(sha) {
  validateSha(sha);
  const evidence=path.join(process.cwd(),'ci-result');
  fs.mkdirSync(evidence,{recursive:true});
  const result={schema:2,run:process.env.GITHUB_RUN_ID,attempt:process.env.GITHUB_RUN_ATTEMPT,commit:sha,core:version(),policy:'C4',conclusion:'failure',reason:'Validation not completed'};
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'castle-central-'));
  let signingKey;
  const target=path.join(temp,'source');
  fs.mkdirSync(target);
  try {
    run('git',['init','-q',target]);
    run('git',['-C',target,'-c','core.hooksPath=/dev/null','-c','protocol.file.allow=never','fetch','--no-tags','--depth=101','https://github.com/'+REPO+'.git',sha]);
    run('git',['-C',target,'-c','core.hooksPath=/dev/null','checkout','-q','--detach','FETCH_HEAD']);
    if(run('git',['-C',target,'rev-parse','HEAD'])!==sha) throw new Error('Source identity mismatch');
    if (/^(120000|160000) /m.test(run('git',['-C',target,'ls-tree','-r','HEAD']))) throw new Error('Symlinks and submodules require separate review');
    // Only manifest and lockfile enter the dependency-audit directory: no target npmrc, scripts or executables.
    const auditDir=path.join(temp,'npm-audit'); fs.mkdirSync(auditDir);
    for(const file of ['package.json','package-lock.json']) {
      if(!fs.statSync(path.join(target,file)).isFile()) throw new Error('Missing npm manifest or lockfile');
      fs.copyFileSync(path.join(target,file),path.join(auditDir,file));
    }
    const baseline=path.join(temp,'previous.json');
    const rootCommit=run('git',['-C',target,'rev-list','--parents','-n','1','HEAD'])===sha;
    fs.writeFileSync(baseline,rootCommit ? '{"lockfileVersion":3,"packages":{"":{}}}' :
      run('git',['-C',target,'show','HEAD^1:package-lock.json']));
    run(process.execPath,[path.join(ROOT,'ci','inventory.cjs'),baseline,path.join(auditDir,'package-lock.json'),
      path.join(evidence,'dependency-delta.json')]);
    const delta=JSON.parse(fs.readFileSync(path.join(evidence,'dependency-delta.json'),'utf8'));
    if(delta.counts.missingIntegrity || delta.counts.sameVersionIntegrityChanged)
      throw new Error('Package integrity absent or changed without a version change');
    const audit=spawnSync('npm',['audit','--json','--package-lock-only','--audit-level=high','--include=dev','--include=optional','--include=peer','--ignore-scripts','--registry=https://registry.npmjs.org',...auditConfig(auditDir)],{cwd:auditDir,encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024});
    let auditJson;
    try {auditJson=JSON.parse(audit.stdout || '')} catch {}
    const av=auditVerdict(auditJson);
    const auditPassed = !audit.error && !audit.signal && audit.status === 0 && av.pass;
    result.dependencyAudit={critical:av.critical??null,high:av.high??null};
    if (!auditPassed) result.reason=av.pass ? 'Dependency audit did not complete successfully' : av.reason;
    const dist=render(target,path.join(temp,'work'));
    provenance.manifest(evidence,dist);
    const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
    const priv=path.join(temp,'private.pem'), pub=path.join(temp,'public.pem');
    fs.writeFileSync(priv,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
    fs.writeFileSync(pub,publicKey.export({type:'spki',format:'pem'}));
    signingKey=privateKey;
    fs.copyFileSync(pub,path.join(evidence,'run-public-key.pem'));
    // Explicit trusted policy config. Never auto-discover/execute a target config JS file.
    const config=path.join(ROOT,'ci','production-policy.json');
    const artifacts=path.join(evidence,'castle');
    const output=spawnSync(process.execPath,[path.join(ROOT,'bin','castle-gate.js'),'scan','--dir',target,'--level','C4','--env','production','--project',REPO,'--commit',sha,'--config',config,'--key',priv,'--output-dir',artifacts],{cwd:ROOT,env:{...process.env,CASTLE_RENDERED_DIR:dist},encoding:'utf8',timeout:480000,maxBuffer:16*1024*1024});
    fs.writeFileSync(path.join(evidence,'engine-summary.log'),(output.stdout||'')+'\n'+(output.stderr||''));
    if(output.error || output.signal || output.status!==0) {
      const reason='Canonical C4 engine did not authorize this release';
      result.reason=auditPassed ? reason : result.reason+' / '+reason;
      throw new Error(reason);
    }
    const certPath=path.join(artifacts,'release-certificate.json');
    const cert=JSON.parse(fs.readFileSync(certPath,'utf8'));
    if(!certificateVerdict(cert,sha)) throw new Error('Missing signed C4 authorization for exact commit');
    run(process.execPath,[path.join(ROOT,'bin','castle-verify.js'),'--cert',certPath,'--key',pub,'--commit',sha]);
    if (!auditPassed) throw new Error('Dependency policy did not authorize release');
    result.conclusion='success'; result.reason='Central C4 and independent certificate verification passed';
    result.certificateDigest=cert.integrity.certificate_digest;
    result.dependencyAudit={critical:0,high:0};
  } catch(err) {
    if(result.reason==='Validation not completed') result.reason=String(err.message).slice(0,200);
  } finally {
    fs.rmSync(temp,{recursive:true,force:true});
    if(process.env.GITHUB_STEP_SUMMARY) {
      const counts=result.dependencyAudit;
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
        '### C4 · '+sha+'\n\nMotor y auditoría: **'+result.conclusion+'**  \nCríticas: '+(counts?.critical??'sin datos')+
        ' · Altas: '+(counts?.high??'sin datos')+'\n');
    }
    fs.writeFileSync(path.join(evidence,'result.json'),JSON.stringify(result,null,2));
    if(signingKey) provenance.seal(evidence,signingKey);
  }
  console.log(result.conclusion==='success'?'CENTRAL C4 PASSED':'CENTRAL C4 BLOCKED: '+result.reason);
  return result.conclusion==='success'?0:1;
}
function reportVerdict(r,sha,core) {
  return isSha(sha) && isSha(core) && r?.schema===2 &&
    typeof r.run==='string' && /^[1-9]\d*$/.test(r.run) && r.run===process.env.GITHUB_RUN_ID &&
    typeof r.attempt==='string' && /^[1-9]\d*$/.test(r.attempt) && r.attempt===process.env.GITHUB_RUN_ATTEMPT &&
    typeof r.certificateDigest==='string' && r.commit===sha && r.core===core && r.policy==='C4' && r.conclusion==='success' &&
    /^[a-f0-9]{64}$/.test(r.certificateDigest||'') && r.dependencyAudit?.critical===0 && r.dependencyAudit?.high===0;
}
function verifyEvidence(dir,sha,core) {
  try {
    const report=JSON.parse(fs.readFileSync(path.join(dir,'result.json'),'utf8'));
    if (!reportVerdict(report,sha,core) || !provenance.verify(dir,report)) return false;
    const file=path.join(dir,'castle','release-certificate.json');
    const cert=JSON.parse(fs.readFileSync(file,'utf8'));
    if (!certificateVerdict(cert,sha) || cert.integrity.certificate_digest!==report.certificateDigest) return false;
    // Never pass GitHub credentials to the independent verifier.
    run(process.execPath,[path.join(ROOT,'bin','castle-verify.js'),'--cert',file,
      '--key',path.join(dir,'run-public-key.pem'),'--commit',sha],{env:{}});
    return true;
  } catch { return false; }
}
function publicationAllowed(valid, approval, receipt, now=Date.now()) {
  return Boolean(valid && approval && approval.expires*1000>now &&
    typeof receipt==='string' && /^[a-f0-9]{64}$/.test(receipt));
}

async function publish(sha) {
  validateSha(sha); const core=version();
  const dir=path.join(process.cwd(),'ci-result');
  const valid=process.env.DOWNLOAD_OUTCOME==='success' && verifyEvidence(dir,sha,core);
  const manifest=valid ? provenance.hash(path.join(dir,'site-manifest.json')) : null;
  const dsse=valid ? provenance.hash(path.join(dir,provenance.envelopeName)) : null;
  const approval=valid ? approved(sha,core,manifest,process.env) : null;
  let receipt=null;
  try {
    receipt=await require('./vault.cjs').archive({repository:REPO,commit:sha,core,run:process.env.GITHUB_RUN_ID,
      attempt:process.env.GITHUB_RUN_ATTEMPT,valid,environment:'production',policy:'C4',manifest,dsse,approval});
  } catch {
    console.error('::error::External audit receipt not verified. Approval refused.');
  }
  const token=await appToken(true);
  try {
    const pass=publicationAllowed(valid,approval,receipt);
    const safeReason=pass ? 'Central C4 and independently verified commit-bound certificate passed.' :
      'Central C4 requires valid evidence, a current separately signed approval and a verified immutable receipt. Consult the private Castle Gate workflow.';
    const summary=safeReason+(dsse?' DSSE SHA-256: '+dsse:'')+
      (pass?' Approval expires: '+approval.expires+'. KMS receipt SHA-256: '+receipt:'');
    const check=await api('/repos/'+REPO+'/check-runs',token,'POST',{
      name:NAME,head_sha:sha,status:'completed',conclusion:pass?'success':'failure',
      external_id:core+':'+sha,details_url:'https://github.com/pantojadiegooo/castle-gate/actions/runs/'+process.env.GITHUB_RUN_ID,
      output:{title:pass?'C4: PASSED':'C4: BLOCKED',summary}
    });
    if(!check.id || check.name!==NAME || String(check.app?.id)!==process.env.CASTLE_GATE_APP_ID || check.external_id!==core+":"+sha || check.head_sha!==sha || check.conclusion!==(pass?'success':'failure')) throw new Error('Check publication did not verify');
    console.log('Published trusted check',check.id,check.conclusion);
    return pass?0:1;
  } finally { await api('/installation/token',token,'DELETE'); }
}
module.exports={auditConfig,verifyEvidence,auditVerdict,certificateVerdict,candidateShas,reportVerdict,publicationAllowed,isSha};
if(require.main===module) {
  (async()=>{
    const [cmd,sha]=process.argv.slice(2);
    if(cmd==='discover') return await discover();
    if(cmd==='validate') return validate(sha);
    if(cmd==='publish') return await publish(sha);
    throw new Error('Unknown bridge operation');
  })().then(code=>{process.exitCode=code||0}).catch(e=>{console.error(e.message);process.exitCode=1});
}
