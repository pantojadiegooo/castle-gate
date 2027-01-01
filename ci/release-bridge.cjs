'use strict';
const provenance=require('./provenance.cjs');
const {render}=require('./render.cjs');
const {approved,ownerDispatch,current,PENDING_SUMMARY}=require('./authorization.cjs');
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

// ---------------------------------------------------------------------------------------------
// Evidence sources for the engine (observe job artifacts + operator files of THIS repository)
// ---------------------------------------------------------------------------------------------
const FETCH_DEPTH=101; // >= engine's 100 first-parent commits for partial secrets history at C4
const BYPASS_ENV='CASTLE_LIVE_BYPASS_HEADER_VALUE';
const BYPASS_HEADER='x-vercel-protection-bypass';
const PRODUCTION_ORIGIN='https://grupocastillo.lat';
const OPERATOR_DIR=path.join(ROOT,'ci','operator');
const OBSERVE_SCHEMA='castle-gate/observe/v1';
const VERCEL_ORIGIN=/^https:\/\/(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.vercel\.app$/;
const sha256File=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const workDir=(sha,env=process.env)=>path.join(env.RUNNER_TEMP||os.tmpdir(),'castle-central-'+validateSha(sha));

function fetchArgs(sha) {
  return ['-c','core.hooksPath=/dev/null','-c','protocol.file.allow=never','fetch','--no-tags','--depth='+FETCH_DEPTH,
    'https://github.com/'+REPO+'.git',validateSha(sha)];
}
function realInside(parent,child) {
  const rel=path.relative(fs.realpathSync(parent),fs.realpathSync(child));
  return rel==='' || (!!rel && !rel.startsWith('..') && !path.isAbsolute(rel));
}
/** A regular, non-symlinked file inside `dir` (resolved), or null. */
function regularInside(dir,rel) {
  if(typeof rel!=='string' || !rel || path.isAbsolute(rel) || rel.split(/[\\/]/).includes('..')) return null;
  const file=path.join(dir,rel);
  try {
    const st=fs.lstatSync(file);
    return st.isFile() && st.nlink===1 && realInside(dir,file) ? file : null;
  } catch { return null; }
}
function readJson(file) { try { return JSON.parse(fs.readFileSync(file,'utf8')); } catch { return null; } }

/**
 * Reads what the observe job recorded for `sha`. Anything missing, inconsistent or for another
 * commit is dropped (=> the engine marks the controls UNEXECUTED; never a PASS).
 */
function loadObservation(dir,sha) {
  const out={siteUrl:null,lighthouseDir:null,cruxFile:null,summary:{deployment:{status:'MISSING'},lighthouse:{status:'MISSING'},crux:{status:'MISSING'}}};
  if(!dir || !fs.existsSync(dir)) return out;
  const dep=readJson(path.join(dir,'deployment.json'));
  if(dep && dep.schema===OBSERVE_SCHEMA && dep.sha===sha) {
    out.summary.deployment={status:String(dep.status).slice(0,20),reason:dep.reason?String(dep.reason).slice(0,200):null};
    if(dep.status==='READY' && VERCEL_ORIGIN.test(dep.url) && /^dpl_[A-Za-z0-9]{1,64}$/.test(dep.id)) {
      out.siteUrl=dep.url;
      out.summary.deployment={status:'READY',url:dep.url,id:dep.id,target:dep.target==='production'?'production':'preview'};
    } else if(dep.status==='READY') out.summary.deployment={status:'REJECTED',reason:'Deployment record is not a commit-bound *.vercel.app deployment'};
  } else if(dep) out.summary.deployment={status:'REJECTED',reason:'Deployment record for another commit or schema'};
  const lh=readJson(path.join(dir,'lighthouse.json'));
  if(lh && lh.schema===OBSERVE_SCHEMA && lh.sha===sha) {
    out.summary.lighthouse={status:String(lh.status).slice(0,20),reason:lh.reason?String(lh.reason).slice(0,200):null};
    const reports=Array.isArray(lh.reports)?lh.reports:[];
    const lhDir=path.join(dir,'lighthouse');
    let ok=out.siteUrl && lh.url===out.siteUrl && reports.length>0 && fs.existsSync(lhDir);
    const hashes=[];
    if(ok) {
      const listed=new Set();
      for(const r of reports) {
        const file=regularInside(dir,r && r.file);
        if(!file || path.dirname(file)!==lhDir || !/^[a-f0-9]{64}$/.test(r.sha256) || sha256File(file)!==r.sha256) { ok=false; break; }
        listed.add(path.basename(file)); hashes.push(r.sha256);
      }
      // The directory handed to --lighthouse must hold exactly the recorded runs.
      if(ok && fs.readdirSync(lhDir).some(n=>!listed.has(n))) ok=false;
    }
    if(ok) {
      out.lighthouseDir=lhDir;
      out.summary.lighthouse={status:lh.status==='OK'?'OK':'PARTIAL',version:String(lh.version).slice(0,20),runs:hashes.length,report_sha256:hashes};
    } else if(reports.length) out.summary.lighthouse={status:'REJECTED',reason:'Lighthouse reports inconsistent with the observation record'};
  }
  const cx=readJson(path.join(dir,'crux.json'));
  if(cx && cx.schema===OBSERVE_SCHEMA && cx.sha===sha) {
    out.summary.crux={status:String(cx.status).slice(0,20),origin:PRODUCTION_ORIGIN,outcome:cx.outcome||null,reason:cx.reason?String(cx.reason).slice(0,200):null};
    const file=cx.status==='OK' && cx.origin===PRODUCTION_ORIGIN ? regularInside(dir,cx.file) : null;
    if(file && path.dirname(file)===path.join(dir,'crux') && /^[a-f0-9]{64}$/.test(cx.sha256) && sha256File(file)===cx.sha256) {
      out.cruxFile=file; out.summary.crux.sha256=cx.sha256;
    } else if(cx.status==='OK') out.summary.crux={status:'REJECTED',reason:'CrUX record inconsistent with the observation record'};
  }
  return out;
}

/**
 * Operator files committed to this repository (protected main). Passed only when present, only
 * from ci/operator/ and never from inside the scanned target.
 */
function operatorFiles(target,operatorDir=OPERATOR_DIR) {
  const out={trustRing:null,attestations:null,summary:{trust_ring:null,attestations:null,notes:[]}};
  const pick=(rel)=>{
    const file=path.join(operatorDir,rel);
    if(!fs.existsSync(file)) return null;
    const inside=regularInside(operatorDir,rel);
    if(!inside) throw new Error('Operator file '+rel+' must be a regular file inside ci/operator/');
    if(target && fs.existsSync(target) && realInside(target,inside)) throw new Error('Operator file '+rel+' lies inside the scanned target');
    return inside;
  };
  const ring=pick('trust-ring.json');
  const att=pick(path.join('attestations','servicios-castillo.json'));
  if(ring) { out.trustRing=ring; out.summary.trust_ring=sha256File(ring); }
  if(att && ring) { out.attestations=att; out.summary.attestations=sha256File(att); }
  else if(att) out.summary.notes.push('Attestations ignored: ci/operator/trust-ring.json is missing');
  return out;
}

function engineArguments({target,sha,config,priv,artifacts,observation,operator,bypass}) {
  const argv=['scan','--dir',target,'--level','C4','--env','production','--project',REPO,'--commit',validateSha(sha),
    '--config',config,'--key',priv,'--output-dir',artifacts];
  if(observation && observation.siteUrl) {
    if(!VERCEL_ORIGIN.test(observation.siteUrl)) throw new Error('Refusing a non-deployment site URL');
    argv.push('--site-url',observation.siteUrl,'--live');
    if(bypass) argv.push('--live-bypass-header',BYPASS_HEADER);
    if(observation.lighthouseDir) argv.push('--lighthouse',observation.lighthouseDir);
    if(observation.cruxFile) argv.push('--crux',observation.cruxFile,'--crux-origin',PRODUCTION_ORIGIN);
  }
  if(operator && operator.trustRing) argv.push('--trust-ring',operator.trustRing);
  if(operator && operator.trustRing && operator.attestations) argv.push('--attestations',operator.attestations);
  return argv;
}

const ENGINE_ENV=['PATH','HOME','LANG','TMPDIR','HTTPS_PROXY','HTTP_PROXY','NO_PROXY','https_proxy','http_proxy','no_proxy',
  'NODE_EXTRA_CA_CERTS','SSL_CERT_FILE','CI','GITHUB_ACTIONS','GITHUB_WORKFLOW','GITHUB_RUN_ID','GITHUB_RUN_NUMBER',
  'GITHUB_REF','GITHUB_SHA','RUNNER_OS','RUNNER_ARCH'];
/** Minimal engine environment: no GitHub/Vercel/CrUX credentials; only the live bypass value. */
function engineEnv(env,dist) {
  const out={CASTLE_RENDERED_DIR:dist};
  for(const k of ENGINE_ENV) if(typeof env[k]==='string') out[k]=env[k];
  if(typeof env[BYPASS_ENV]==='string' && env[BYPASS_ENV]) out[BYPASS_ENV]=env[BYPASS_ENV];
  return out;
}
function scrub(text,secret) { return secret ? String(text).split(secret).join('<redacted>') : String(text); }
/** Fail closed if the bypass secret reached any evidence file. */
function assertNoSecret(dir,secret) {
  if(!secret || !fs.existsSync(dir)) return;
  const needle=Buffer.from(secret);
  const walk=d=>{ for(const e of fs.readdirSync(d,{withFileTypes:true})) {
    const f=path.join(d,e.name);
    if(e.isDirectory()) walk(f);
    else if(e.isFile() && fs.readFileSync(f).includes(needle)) throw new Error('Secret material found in evidence');
  } };
  walk(dir);
}
function gateSummary(artifacts) {
  const ev=readJson(path.join(artifacts,'evidence.json'));
  const a=ev && ev.assessment;
  if(!a) return null;
  const c=a.evidence_coverage||{};
  const num=v=>typeof v==='number' && Number.isFinite(v) ? v : null;
  return {state:String(a.gate_decision),applicable_coverage_ratio:num(c.applicable_coverage_ratio),
    minimum_applicable_coverage_ratio:num(c.minimum_applicable_coverage_ratio),measured_weight:num(c.measured_weight),
    applicable_weight:num(c.applicable_weight),nominal_weight:num(c.nominal_weight),na_excluded_weight:num(c.na_excluded_weight),
    security_data_missing:Array.isArray(c.security_data?.missing)?c.security_data.missing:null,
    unmeasured_controls:Array.isArray(c.unmeasured_controls)?c.unmeasured_controls:null};
}
function runEngine(argv,{env,nodeArgs=[]}) {
  return spawnSync(process.execPath,[...nodeArgs,path.join(ROOT,'bin','castle-gate.js'),...argv],
    {cwd:ROOT,env,encoding:'utf8',timeout:480000,maxBuffer:64*1024*1024});
}

// ---------------------------------------------------------------------------------------------
// prepare: untrusted build, NO secrets in this step. validate: engine with all evidence.
// ---------------------------------------------------------------------------------------------
function prepare(sha,env=process.env) {
  validateSha(sha);
  const work=workDir(sha,env);
  fs.rmSync(work,{recursive:true,force:true});
  fs.mkdirSync(work,{recursive:true,mode:0o700});
  const evidence=path.join(process.cwd(),'ci-result');
  fs.mkdirSync(evidence,{recursive:true});
  const state={schema:1,commit:sha,ok:false,reason:'Preparation not completed',dependencyAudit:null,auditPassed:false,auditReason:null};
  const target=path.join(work,'source');
  fs.mkdirSync(target);
  try {
    run('git',['init','-q',target]);
    run('git',['-C',target,...fetchArgs(sha)]);
    run('git',['-C',target,'-c','core.hooksPath=/dev/null','checkout','-q','--detach','FETCH_HEAD']);
    if(run('git',['-C',target,'rev-parse','HEAD'])!==sha) throw new Error('Source identity mismatch');
    if (/^(120000|160000) /m.test(run('git',['-C',target,'ls-tree','-r','HEAD']))) throw new Error('Symlinks and submodules require separate review');
    // Only manifest and lockfile enter the dependency-audit directory: no target npmrc, scripts or executables.
    const auditDir=path.join(work,'npm-audit'); fs.mkdirSync(auditDir);
    for(const file of ['package.json','package-lock.json']) {
      if(!fs.statSync(path.join(target,file)).isFile()) throw new Error('Missing npm manifest or lockfile');
      fs.copyFileSync(path.join(target,file),path.join(auditDir,file));
    }
    const baseline=path.join(work,'previous.json');
    const rootCommit=run('git',['-C',target,'rev-list','--parents','-n','1','HEAD'])===sha;
    fs.writeFileSync(baseline,rootCommit ? '{"lockfileVersion":3,"packages":{"":{}}}' :
      run('git',['-C',target,'show','HEAD^1:package-lock.json']));
    run(process.execPath,[path.join(ROOT,'ci','inventory.cjs'),baseline,path.join(auditDir,'package-lock.json'),
      path.join(evidence,'dependency-delta.json')]);
    const delta=JSON.parse(fs.readFileSync(path.join(evidence,'dependency-delta.json'),'utf8'));
    if(delta.counts.missingIntegrity || delta.counts.sameVersionIntegrityChanged)
      throw new Error('Package integrity absent or changed without a version change');
    // The bridge's own npm audit stays, independent of the engine's online OSV audit.
    const audit=spawnSync('npm',['audit','--json','--package-lock-only','--audit-level=high','--include=dev','--include=optional','--include=peer','--ignore-scripts','--registry=https://registry.npmjs.org',...auditConfig(auditDir)],{cwd:auditDir,encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024});
    let auditJson;
    try {auditJson=JSON.parse(audit.stdout || '')} catch {}
    const av=auditVerdict(auditJson);
    state.auditPassed = !audit.error && !audit.signal && audit.status === 0 && av.pass;
    state.dependencyAudit={critical:av.critical??null,high:av.high??null};
    if (!state.auditPassed) state.auditReason=av.pass ? 'Dependency audit did not complete successfully' : av.reason;
    const dist=render(target,path.join(work,'work'));
    provenance.manifest(evidence,dist);
    state.ok=true; state.reason=null;
  } catch(err) {
    state.reason=String(err.message).slice(0,200);
  } finally {
    fs.writeFileSync(path.join(work,'state.json'),JSON.stringify(state),{mode:0o600});
  }
  console.log(state.ok?'Candidate prepared':'Preparation failed: '+state.reason);
  return 0;
}
function readState(work,sha) {
  const state=readJson(path.join(work,'state.json'));
  if(!state || state.schema!==1 || state.commit!==sha || typeof state.ok!=='boolean') throw new Error('Preparation state missing or invalid');
  return state;
}

function validate(sha,opts={}) {
  validateSha(sha);
  const env=opts.env||process.env;
  const work=opts.work||workDir(sha,env);
  const evidence=opts.evidence||path.join(process.cwd(),'ci-result');
  const observeDir=opts.observeDir||path.resolve(env.CASTLE_OBSERVE_DIR||'observe');
  const secret=typeof env[BYPASS_ENV]==='string' && env[BYPASS_ENV] ? env[BYPASS_ENV] : null;
  fs.mkdirSync(evidence,{recursive:true});
  const result={schema:2,run:env.GITHUB_RUN_ID,attempt:env.GITHUB_RUN_ATTEMPT,commit:sha,core:opts.core||version(),policy:'C4',conclusion:'failure',reason:'Validation not completed'};
  let signingKey;
  try {
    const state=readState(work,sha);
    result.dependencyAudit=state.dependencyAudit;
    if(!state.ok) { result.reason=state.reason; throw new Error(state.reason); }
    const target=path.join(work,'source'), dist=path.join(work,'work','dist');
    if(!fs.statSync(path.join(dist,'index.html')).isFile()) throw new Error('Missing rendered build');
    const auditPassed=state.auditPassed===true;
    if(!auditPassed) result.reason=state.auditReason||'Dependency audit did not complete successfully';
    const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
    const priv=path.join(work,'private.pem'), pub=path.join(work,'public.pem');
    fs.writeFileSync(priv,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
    fs.writeFileSync(pub,publicKey.export({type:'spki',format:'pem'}));
    signingKey=privateKey;
    fs.copyFileSync(pub,path.join(evidence,'run-public-key.pem'));
    const observation=loadObservation(observeDir,sha);
    result.observation=observation.summary;
    const operator=operatorFiles(target,opts.operatorDir||OPERATOR_DIR);
    result.operator=operator.summary;
    // Explicit trusted policy config. Never auto-discover/execute a target config JS file.
    const config=opts.config||path.join(ROOT,'ci','production-policy.json');
    const artifacts=path.join(evidence,'castle');
    const argv=engineArguments({target,sha,config,priv,artifacts,observation,operator,bypass:Boolean(secret)});
    const output=runEngine(argv,{env:{...engineEnv(env,dist),...(opts.engineEnv||{})},nodeArgs:opts.nodeArgs||[]});
    fs.writeFileSync(path.join(evidence,'engine-summary.log'),scrub((output.stdout||'')+'\n'+(output.stderr||''),secret));
    assertNoSecret(evidence,secret);
    result.gate=gateSummary(artifacts);
    result.evidencePending=result.gate?.state==='EVIDENCE_PENDING';
    if(output.error || output.signal || output.status!==0) {
      const reason=result.evidencePending ? 'Evidence pending: C4 coverage or security/data execution incomplete' : 'Canonical C4 engine did not authorize this release';
      result.reason=auditPassed ? reason : result.reason+' / '+reason;
      throw new Error(reason);
    }
    const certPath=path.join(artifacts,'release-certificate.json');
    const cert=JSON.parse(fs.readFileSync(certPath,'utf8'));
    if(!certificateVerdict(cert,sha)) throw new Error('Missing signed C4 authorization for exact commit');
    run(process.execPath,[path.join(ROOT,'bin','castle-verify.js'),'--cert',certPath,'--key',pub,'--commit',sha],{env:{PATH:env.PATH}});
    if (!auditPassed) throw new Error('Dependency policy did not authorize release');
    result.conclusion='success'; result.reason='Central C4 and independent certificate verification passed';
    result.certificateDigest=cert.integrity.certificate_digest;
    result.dependencyAudit={critical:0,high:0};
  } catch(err) {
    if(result.reason==='Validation not completed') result.reason=scrub(String(err.message),secret).slice(0,200);
  } finally {
    fs.rmSync(work,{recursive:true,force:true});
    if(env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY,stepSummary(sha,result));
    fs.writeFileSync(path.join(evidence,'result.json'),JSON.stringify(result,null,2));
    // A sealing failure leaves the evidence unverifiable: the publisher then reports failure.
    if(signingKey) try { provenance.seal(evidence,signingKey); } catch(err) { console.error('Evidence not sealed: '+String(err.message).slice(0,200)); }
  }
  console.log(result.conclusion==='success'?'CENTRAL C4 PASSED':'CENTRAL C4 BLOCKED: '+result.reason);
  return result.conclusion==='success'?0:1;
}
function stepSummary(sha,result) {
  const counts=result.dependencyAudit, g=result.gate, d=result.observation?.deployment;
  const pct=v=>typeof v==='number'?(v*100).toFixed(1)+'%':'sin datos';
  return '### C4 · '+sha+'\n\nMotor y auditoría: **'+result.conclusion+'**'+(g?' · estado del motor: **'+g.state+'**':'')+
    '  \nCobertura aplicable: **'+pct(g?.applicable_coverage_ratio)+'** (mínimo '+pct(g?.minimum_applicable_coverage_ratio)+')'+
    (g?.security_data_missing?.length?' · seguridad/datos sin ejecutar: '+g.security_data_missing.join(', '):'')+
    '  \nDespliegue observado: '+(d?.url||('sin despliegue ('+(d?.status||'MISSING')+')'))+
    ' · Lighthouse: '+(result.observation?.lighthouse?.status||'MISSING')+' · CrUX: '+(result.observation?.crux?.outcome||result.observation?.crux?.status||'MISSING')+
    '  \nCríticas: '+(counts?.critical??'sin datos')+' · Altas: '+(counts?.high??'sin datos')+'\n';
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

/** Unverified hint only: a pending result is re-evaluated sooner (more checks, never a PASS). */
function pendingMarker(dir) {
  const r=readJson(path.join(dir,'result.json'));
  return Boolean(r && r.evidencePending===true && r.conclusion==='failure');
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
    const pending=!pass && process.env.DOWNLOAD_OUTCOME==='success' && pendingMarker(dir);
    const summary=safeReason+(pending?' '+PENDING_SUMMARY:'')+(dsse?' DSSE SHA-256: '+dsse:'')+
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
module.exports={auditConfig,verifyEvidence,auditVerdict,certificateVerdict,candidateShas,reportVerdict,publicationAllowed,isSha,
  fetchArgs,FETCH_DEPTH,loadObservation,operatorFiles,engineArguments,engineEnv,assertNoSecret,gateSummary,prepare,validate,
  stepSummary,pendingMarker,BYPASS_ENV,PRODUCTION_ORIGIN};
if(require.main===module) {
  (async()=>{
    const [cmd,sha]=process.argv.slice(2);
    if(cmd==='discover') return await discover();
    if(cmd==='prepare') return prepare(sha);
    if(cmd==='validate') return validate(sha);
    if(cmd==='publish') return await publish(sha);
    throw new Error('Unknown bridge operation');
  })().then(code=>{process.exitCode=code||0}).catch(e=>{console.error(e.message);process.exitCode=1});
}
