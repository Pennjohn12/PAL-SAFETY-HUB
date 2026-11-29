// Local inactive completion preparation. No SDK resolution, process or network.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildDailySafetyRevisionSource} from './package8-daily-safety-revision-source.mjs';
import {buildDailySafetyRevisionRules} from './package8-daily-safety-revision-rules.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('DAILY_COMPLETION_SOURCE_DENIED');};
export function buildRevisionSignatureV2Source(read=()=>fs.readFileSync(new URL('../functions/daily-safety-revision-signature-service.js',import.meta.url))){
  const bytes=read();if(!Buffer.isBuffer(bytes)||sha(bytes)!=='17d84869a5539e5e252314030029c76d1e75afea9ce81233e3494a1f74b140ac')return deny();
  let source=bytes.toString('utf8');
  // Preserve the qualified v1 source. V2 binds the complete normalized request
  // in the atomic operation record, allowing a trusted final reader to check
  // signature content against its request fingerprint without knowing a secret
  // idempotency-key preimage. V1 receipts are NOT silently promoted to V2.
  for(const [before,after]of [["VERSION='daily-safety-revision-signature-v1'","VERSION='daily-safety-revision-signature-v2'"],
    ['operation:{...common,result},','operation:{...common,request:r,result},']]){
    if(source.split(before).length!==2)return deny();source=source.replace(before,()=>after);
  }
  return source;
}
export const COMPLETION_PINS=Object.freeze({
  'functions/daily-safety-revision-completion-evidence.js':'83e8f4a07261b0ac712e4b6a79306885811fe0956b3f7791c0a7e5b95da95bf6',
  'functions/daily-safety-revision-completion-service.js':'4b59d346226f3acd262dc9ff5cc9ef7b860c13272997aff6dc76e3a89ca27fb3'
});
export function buildDailyCompletionRules(){
  const base=buildDailySafetyRevisionRules(),anchor='    match /dailySafetyRevisionAudits/{document=**} { allow read, write: if false; }';
  if(base.rules.split(anchor).length!==2)return deny();
  const rules=base.rules.replace(anchor,()=>['dailySafetyRevisionCompletions','dailySafetyRevisionCompletionOperations','dailySafetyRevisionCompletionAudits']
    .map(name=>'    match /'+name+'/{document=**} { allow read, write: if false; }').join('\n')+'\n'+anchor);
  return Object.freeze({rules,sha256:sha(rules),state:'INACTIVE_IN_MEMORY_ONLY_NO_COMPILER_OR_DEPLOYMENT_CREDIT'});
}
function readLocal(name){if(!Object.hasOwn(COMPLETION_PINS,name))return deny();const file=new URL('../'+name,import.meta.url),stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>262144)return deny();return fs.readFileSync(file);}
export function buildDailyCompletionSource(read=readLocal){try{
  const base=buildDailySafetyRevisionSource();if(sha(JSON.stringify(base.manifest))!=='7c79b6c0055a1a92f877a0a30bdfc3a017a5ab7fd2c5ea69b372d200268b4171')return deny();
  const files={...base.files},manifest=structuredClone(base.manifest),add=(name,body,source,sourceSha256)=>{
    if(Object.hasOwn(files,name))return deny();files[name]=body;manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256});
  };
  for(const [name,pin]of Object.entries(COMPLETION_PINS)){
    const raw=read(name);if(!Buffer.isBuffer(raw)||sha(raw)!==pin)return deny();let body=raw.toString('utf8');
    for(const module of ['privileged-auth-policy','activation-mode']){
      const before="require('../functions-employee-link/"+module+"')",after="require('../"+module+"')";
      if(body.includes(before)){if(body.split(before).length!==2)return deny();body=body.replace(before,()=>after);manifest.requireRewrites.push({source:name,from:before,to:after});}
    }
    add('linked-field/'+name.slice(10),body,name,pin);
  }
  const v2=buildRevisionSignatureV2Source().replace("require('../functions-employee-link/activation-mode')","require('../activation-mode')");
  add('linked-field/daily-safety-revision-signature-v2-service.js',v2,'GENERATED_PINNED_SIGNATURE_V2',sha(v2));
  const factory=`'use strict';
const base=require('./daily-safety-revision-inactive');
const {createDailySafetyRevisionSignatureService}=require('./linked-field/daily-safety-revision-signature-v2-service');
const {createDailySafetyRevisionCompletionService}=require('./linked-field/daily-safety-revision-completion-service');
const {createLinkedFieldTimestampProviders}=require('./linked-field/linked-field-submission-production-binding');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
module.exports=options=>{
  const deny=()=>{throw Object.assign(Error('Daily safety completion is unavailable.'),{code:'permission-denied'});};
  try{
    const keys=['db','authApi','now','readActivationMode','Timestamp','FieldValue'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
    const values=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];}));
    const {Timestamp,FieldValue,...ports}=values,providers={...ports,...createLinkedFieldTimestampProviders({Timestamp,FieldValue}),canUseLegacyFieldForm};
    return Object.freeze({...base(values),...createDailySafetyRevisionSignatureService(providers),...createDailySafetyRevisionCompletionService(providers)});
  }catch{return deny();}
};
`;
  const entry='daily-safety-completion-inactive.js';add(entry,factory,'GENERATED_FIXED_COMPLETION_FACTORY',sha(factory));
  for(const name of [entry,'linked-field/daily-safety-revision-signature-v2-service.js',...Object.keys(COMPLETION_PINS).map(p=>'linked-field/'+p.slice(10))])
    for(const spec of inspectLegacyRequires(files[name])){
      if(spec==='node:crypto')continue;if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(!path.posix.extname(target))target+='.js';
      if(!Object.hasOwn(files,target))return deny();
    }
  manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);manifest.canonicalFiles+=2;
  manifest.completionFactory=entry;manifest.completionRulesSha256=buildDailyCompletionRules().sha256;
  manifest.scope='INACTIVE_COMPLETION_AND_REQUEST_BOUND_V2_SIGNATURE_SOURCE_ONLY';
  manifest.qualification='New69 bytes UNQUALIFIED. Original65 preserved; no SDK/native/browser/Auth/HTTP/rules evidence inherited. Ten internal methods,17 unchanged default exports. V1 signatures never silently promoted. Immutable terminal overlay; no active history/UI/chaining or deployment.';
  if(Object.keys(files).length!==69||manifest.files.length!==69||manifest.callableNames.length!==17)return deny();return {files,manifest};
}catch{return deny();}}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{if(process.argv.length!==3||process.argv[2]!=='--emit-completion-source')deny();console.log(JSON.stringify(buildDailyCompletionSource()));}
  catch{console.log('P8_DAILY_COMPLETION_SOURCE_FAIL');process.exitCode=1;}
}
