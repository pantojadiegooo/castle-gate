'use strict';
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {isDeepStrictEqual}=require('node:util');
const {createDsseEnvelope,verifyDsseEnvelope}=require('../castle-gate/crypto/dsse');
const {canonicalHash}=require('../castle-gate/crypto/canonicalizer');
const {image}=require('./render.cjs');
const hash=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const source='https://github.com/pantojadiegooo/servicios-castillo';
const builder='https://github.com/pantojadiegooo/castle-gate';
const envelopeName='provenance.dsse.json';

function manifest(dir,dist) {
  const entries=[];
  function visit(folder) {
    for(const entry of fs.readdirSync(folder,{withFileTypes:true}).sort((a,b)=>a.name<b.name?-1:1)) {
      const file=path.join(folder,entry.name);
      if(entry.isDirectory()) visit(file);
      else if(entry.isFile()) entries.push({name:path.relative(dist,file).split(path.sep).join('/'),sha256:hash(file)});
      else throw Error('Unsupported output');
    }
  }
  visit(dist);
  if(!entries.some(x=>x.name==='index.html')) throw Error('Incomplete build');
  fs.writeFileSync(path.join(dir,'site-manifest.json'),JSON.stringify(entries));
}
function statement(dir,report) {
  const subjects=['result.json','site-manifest.json','dependency-delta.json','run-public-key.pem'];
  const evidence=['castle/evidence.json','castle/sbom-cyclonedx.json'];
  if(report.conclusion==='success') {
    const entries=JSON.parse(fs.readFileSync(path.join(dir,'site-manifest.json'),'utf8'));
    const names=new Set();
    if(!Array.isArray(entries) || !entries.every(entry=>{
      const name=entry?.name;
      if(typeof name!=='string' || !/^[a-f0-9]{64}$/.test(entry?.sha256) ||
        name.includes('\\') || name.split('/').some(part=>!part || part==='.' || part==='..') || names.has(name))
        return false;
      names.add(name);
      return true;
    }) || !names.has('index.html')) throw Error('Invalid build manifest');
    const bound=JSON.parse(fs.readFileSync(path.join(dir,evidence[0]),'utf8'));
    const sbom=JSON.parse(fs.readFileSync(path.join(dir,evidence[1]),'utf8'));
    if(bound?.target_system?.commit_sha!==report.commit || bound?.target_system?.environment!=='production' ||
      bound?.assessment?.gate_level!=='C4' || bound?.assessment?.gate_decision!=='PASSED' ||
      sbom?.bomFormat!=='CycloneDX' || !Array.isArray(sbom.components) ||
      bound?.artifacts?.sbom_cyclonedx_sha256!==canonicalHash(sbom)) throw Error('Invalid bound evidence or SBOM');
    subjects.push('castle/release-certificate.json',...evidence);
  } else {
    subjects.push(...evidence.filter(name=>fs.existsSync(path.join(dir,name))));
  }
  return {
    _type:'https://in-toto.io/Statement/v1',
    subject:subjects.map(name=>({name,digest:{sha256:hash(path.join(dir,name))}})),
    predicateType:'https://slsa.dev/provenance/v1',
    predicate:{
      buildDefinition:{
        buildType:builder+'/blob/'+report.core+'/.github/workflows/central-release-gate.yml',
        externalParameters:{repository:source,commit:report.commit,policy:'C4'},
        resolvedDependencies:[
          {uri:'git+'+source,digest:{gitCommit:report.commit}},
          {uri:'git+'+builder,digest:{gitCommit:report.core}},
          {uri:'docker://'+image.split('@')[0],digest:{sha256:image.split('@sha256:')[1]}},
          {uri:builder+'/blob/'+report.core+'/ci/production-policy.json',digest:{sha256:hash(path.join(__dirname,'production-policy.json'))}}
        ]
      },
      runDetails:{builder:{id:builder+'/.github/workflows/central-release-gate.yml@refs/heads/main'},
        metadata:{invocationId:builder+'/actions/runs/'+report.run+'/attempts/'+report.attempt}}
    }
  };
}
function seal(dir,key) {
  const report=JSON.parse(fs.readFileSync(path.join(dir,'result.json')));
  const envelope=createDsseEnvelope(statement(dir,report),key);
  fs.writeFileSync(path.join(dir,envelopeName),JSON.stringify(envelope));
}
function verify(dir,report) {
  const envelope=JSON.parse(fs.readFileSync(path.join(dir,envelopeName)));
  const key=fs.readFileSync(path.join(dir,'run-public-key.pem'),'utf8');
  if(crypto.createPublicKey(key).asymmetricKeyType!=='ed25519') return false;
  const result=verifyDsseEnvelope(envelope,key);
  return result.valid && result.payloadType==='application/vnd.in-toto+json' &&
    isDeepStrictEqual(result.statement,statement(dir,report));
}
module.exports={manifest,seal,verify,hash,envelopeName};
