// Offline source bundle builder. Does not install SDKs, build containers,
// resolve credentials, invoke Cloud Run or produce a runnable native image.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {copyFileSync,existsSync,mkdtempSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
const top=fileURLToPath(new URL('../',import.meta.url));
const source=execFileSync(process.execPath,[join(top,'tools','employee-certification-disabled-source-package.mjs')],
  {encoding:'utf8',cwd:top,timeout:15000});
const {artifact}=JSON.parse(source.trim().split(/\r?\n/).at(-1));
assert.ok(artifact);
const tagged=JSON.parse(readFileSync(join(artifact,'source-manifest.json'),'utf8'));
assert.equal(tagged.enabled,false);
const target=mkdtempSync(join(tmpdir(),'pal-employee-cert-deployment-src-'));
const {cpSync,mkdirSync}=await import('node:fs');
for(const dirname of ['functions','functions-employee-link','functions-public-intake'])
  cpSync(join(artifact,dirname),join(target,dirname),{recursive:true,errorOnExist:true,force:false});
const stage='functions/employee-certification-deployment/';
mkdirSync(join(target,stage),{recursive:true});
copyFileSync(join(top,stage,'runtime.cjs'),join(target,stage,'runtime.cjs'));
copyFileSync(join(top,stage,'Dockerfile'),join(target,'Dockerfile'));
const deps={'@google-cloud/storage':'7.21.0','firebase-admin':'12.7.0','google-auth-library':'9.15.1'};
const upstream=readFileSync(join(top,'functions/pnpm-lock.yaml'),'utf8').replaceAll('\r\n','\n');
assert.match(upstream,/^lockfileVersion: '9.0'$/m);
for(const [name,version] of Object.entries(deps)){
  const key=name.startsWith('@')?"'"+name+'@'+version+"'":name+'@'+version;
  assert.equal(upstream.split('\n').filter(row=>row==='  '+key+':').length,2,'Expected package and snapshot pins');
}
const importers=Object.entries(deps).map(([name,version])=>
  '      '+(name.startsWith('@')?"'"+name+"'":name)+':\n        specifier: '+version+'\n        version: '+version).join('\n');
const lock=upstream.replace(/^importers:\n[\s\S]*?(?=^packages:)/m,'importers:\n\n  .:\n    dependencies:\n'+importers+'\n\n');
assert.notEqual(lock,upstream);
writeFileSync(join(target,'pnpm-lock.yaml'),lock,{flag:'wx'});
writeFileSync(join(target,'package.json'),JSON.stringify({name:'pal-employee-cert-staging',
  private:true,engines:{node:'24.15.0'},packageManager:'pnpm@10.11.0',dependencies:deps},null,2)+'\n',{flag:'wx'});
const hash=path=>createHash('sha256').update(readFileSync(join(target,path))).digest('hex');
for(const {file,sha256} of tagged.files.filter(row=>row.file.startsWith('functions')))
  assert.equal(hash(file),sha256);
assert.equal(existsSync(join(target,'node_modules')),false);
const entry=join(target,stage,'runtime.cjs');
// Isolated import probes source closure only; runtime dependencies remain
// unloaded. A normal entry invocation with no manifest must also fail closed.
assert.equal(typeof (await import(pathToFileURL(entry))).default.pinManifest,'function');
const {spawnSync}=await import('node:child_process');
const env={...process.env};
for(const k of Object.keys(env)) if (/^(PAL_|NODE_PATH$|NODE_OPTIONS$|GOOGLE_CLOUD_PROJECT$|K_SERVICE$)/i.test(k)) delete env[k];
const child=spawnSync(process.execPath,[entry],{cwd:target,env,encoding:'utf8',timeout:10000});
assert.equal(child.status,1);
assert.match(child.stderr,/did not start/);
const files=[...tagged.files.filter(row=>row.file.startsWith('functions')).map(row=>row.file),
  stage+'runtime.cjs','Dockerfile','package.json','pnpm-lock.yaml'].sort();
const evidence=JSON.stringify({schema:1,project:'pal-safety-hub-staging',imageBuilt:false,
  files:files.map(file=>({file,sha256:hash(file)}))},null,2)+'\n';
writeFileSync(join(target,'deployment-source-manifest.json'),evidence,{flag:'wx'});
console.log(JSON.stringify({target,files:files.length,sourceSha256:createHash('sha256').update(evidence).digest('hex'),
  entryClosureChecked:true,missingManifestRejected:true,imageBuilt:false}));
