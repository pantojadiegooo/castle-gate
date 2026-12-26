'use strict';
const fs=require('node:fs');
const path=require('node:path');
const {execFileSync}=require('node:child_process');
const image='node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e';

function render(source,work) {
  fs.mkdirSync(work,{mode:0o700});
  for(const name of ['package.json','package-lock.json'])
    fs.copyFileSync(path.join(source,name),path.join(work,name));
  const lock=JSON.parse(fs.readFileSync(path.join(work,'package-lock.json')));
  for(const [location,pkg] of Object.entries(lock.packages)) {
    if(location && (!pkg.integrity || !/^https:\/\/registry\.npmjs\.org\//.test(pkg.resolved)))
      throw Error('Dependency outside approved registry or missing integrity');
  }
  const opts={cwd:work,timeout:240000,stdio:'pipe',maxBuffer:8*1024*1024};
  // Install from manifests only. No source scripts, target npmrc or inherited CI tokens.
  execFileSync('npm',['ci','--ignore-scripts','--no-audit','--no-fund','--registry=https://registry.npmjs.org'],
    {...opts,env:{PATH:process.env.PATH,HOME:work,npm_config_cache:process.env.CASTLE_NPM_CACHE || path.join(path.dirname(work),'npm-cache'),HTTPS_PROXY:process.env.HTTPS_PROXY,HTTP_PROXY:process.env.HTTP_PROXY,NODE_EXTRA_CA_CERTS:process.env.NODE_EXTRA_CA_CERTS}});
  for(const name of fs.readdirSync(source)) {
    if(['.git','node_modules','.npmrc','.npm-cache','dist','package.json','package-lock.json'].includes(name)) continue;
    fs.cpSync(path.join(source,name),path.join(work,name),{recursive:true});
  }
  execFileSync('docker',['run','--rm','--network=none','--cap-drop=ALL','--security-opt=no-new-privileges',
    '--read-only','--pids-limit=256','--memory=3g','--cpus=2','--user',process.getuid()+':'+process.getgid(),
    '--tmpfs','/tmp:rw,nosuid,nodev,size=256m','--env','HOME=/tmp','--env','ASTRO_TELEMETRY_DISABLED=1',
    '--env','CI=true','--volume',work+':/site:rw','--workdir','/site',image,
    'node','node_modules/astro/bin/astro.mjs','build'],opts);
  const dist=path.join(work,'dist');
  let total=0;
  function check(file) {
    const st=fs.lstatSync(file);
    if(st.isDirectory()) return fs.readdirSync(file).forEach(f=>check(path.join(file,f)));
    if(!st.isFile() || st.nlink!==1 || (total+=st.size)>512*1024*1024)
      throw Error('Invalid render output');
  }
  check(dist);
  if(!fs.statSync(path.join(dist,'index.html')).size) throw Error('Missing home page');
  return dist;
}
module.exports={render,image};
