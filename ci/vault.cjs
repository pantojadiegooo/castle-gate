'use strict';
// Successful decisions require an independent receipt. Restrict the AWS role to the trusted workflow.
const {execFileSync}=require('node:child_process');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const crypto=require('node:crypto');
function config(env) {
  const {VAULT_ROLE:role,VAULT_KEY:key,VAULT_BUCKET:bucket,VAULT_MODE:mode}=env;
  if(!mode && !role && !key && !bucket) return null;
  const arn=/^arn:aws:kms:([a-z0-9-]+):(\d{12}):key\/([a-f0-9-]{36})$/.exec(key);
  if(mode!=='required'|| !arn || !/^arn:aws:iam::\d{12}:role\/[a-zA-Z0-9_+=,.@/-]+$/.test(role) ||
    role.split(':')[4]!==arn[2] || !bucket || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket))
    throw Error('Incomplete or invalid vault settings');
  return {key,role,bucket,region:arn[1],account:arn[2]};
}

async function oidc(env) {
  const url=new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if(url.protocol!=='https:' || !url.hostname.endsWith('.actions.githubusercontent.com')) throw Error('Unexpected OIDC endpoint');
  url.searchParams.set('audience','sts.amazonaws.com');
  const response=await fetch(url,{redirect:'error',headers:{Authorization:'Bearer '+env.ACTIONS_ID_TOKEN_REQUEST_TOKEN},signal:AbortSignal.timeout(15000)});
  if(!response.ok) throw Error('OIDC unavailable');
  const {value}=await response.json();
  if(!value) throw Error('Missing OIDC token');
  return value;
}

function writeReceipt(record,cfg,dir,aws,now=Date.now()) {
  const data=Buffer.from(JSON.stringify(record));
  const digest=crypto.createHash('sha256').update(data).digest();
  const alg='ECDSA_SHA_256';
  const file=path.join(dir,'digest');
  fs.writeFileSync(file,digest);
  const params=['--key-id',cfg.key,'--message-type','DIGEST','--message','fileb://'+file,'--signing-algorithm',alg];
  const signed=aws('kms','sign',...params);
  if(!signed.Signature || signed.KeyId!==cfg.key || signed.SigningAlgorithm!==alg) throw Error('Invalid KMS result');
  const sig=path.join(dir,'signature');
  fs.writeFileSync(sig,Buffer.from(signed.Signature,'base64'));
  if(aws('kms','verify',...params,'--signature','fileb://'+sig).SignatureValid!==true) throw Error('KMS verification failed');
  const body=path.join(dir,'receipt.json');
  fs.writeFileSync(body,JSON.stringify({recordBase64:data.toString('base64'),...signed}));
  const nonce=record.approval?.nonce;
  if(record.approval && !/^[a-f0-9]{32}$/.test(nonce)) throw Error('Invalid approval nonce');
  const key=nonce ? 'castle-gate/approvals/'+nonce+'.json' :
    'castle-gate/'+record.commit+'/'+record.run+'-'+record.attempt+'.json';
  const retain=new Date(now+90*86400000).toISOString();
  const location=['--bucket',cfg.bucket,'--key',key,'--expected-bucket-owner',cfg.account];
  const checksum=crypto.createHash('sha256').update(fs.readFileSync(body)).digest('base64');
  const put=aws('s3api','put-object',...location,'--body',body,'--if-none-match','*','--checksum-sha256',checksum,
    '--object-lock-mode','COMPLIANCE','--object-lock-retain-until-date',retain);
  if(!put.VersionId || put.VersionId==='null' || put.ChecksumSHA256!==checksum) throw Error('Storage receipt missing');
  const ret=aws('s3api','get-object-retention',...location,'--version-id',put.VersionId).Retention;
  if(ret?.Mode!=='COMPLIANCE' || !(Date.parse(ret.RetainUntilDate)>=Date.parse(retain)-1000)) throw Error('Retention not confirmed');
  return digest.toString('hex');
}

async function archive(record,env=process.env) {
  const cfg=config(env);
  if(!cfg) return null;
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'castle-vault-'));
  try {
    const token=path.join(dir,'jwt');
    fs.writeFileSync(token,await oidc(env),{mode:0o600});
    const aws=(...args)=>JSON.parse(execFileSync('aws',[...args,'--output','json','--no-cli-pager'],{
      timeout:30000,stdio:['ignore','pipe','pipe'],encoding:'utf8',
      env:{HOME:dir,PATH:env.PATH,AWS_REGION:cfg.region,AWS_ROLE_ARN:cfg.role,AWS_WEB_IDENTITY_TOKEN_FILE:token,
        AWS_ROLE_SESSION_NAME:'castle-'+record.run,AWS_EC2_METADATA_DISABLED:'true'}}));
    return writeReceipt(record,cfg,dir,aws);
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
}
module.exports={config,writeReceipt,archive};
