// Source-only addon to the exact current 54-file bundle. Original entry, route
// names, disabled gates and historical manifests remain byte-for-byte intact.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildServerPendingSource} from './package8-server-pending-source.mjs';
import {inspectLegacyRequires} from './package8-legacy-backend-source.mjs';
import {sha} from './package8-legacy-incident-candidate.mjs';
import {buildDailySafetyRevisionRules} from './package8-daily-safety-revision-rules.mjs';
const root=new URL('../',import.meta.url),BASE='fb029c6c8f97586161f01d662790e2f4803f02197d413c13b8138fac41e6250c';
export const REVISION_PINS=Object.freeze({
  'tools/package8-server-pending-source.mjs':'74b1ec2f91246e2d4e5d93e0be1bf79570e966de841b2417810035522b42962b',
  'functions/daily-safety-revision-production-binding.js':'4a618ad8616c00434fb46eb900410930a0b375beea04fcdfaf87f15fc558d1e4',
  'functions/daily-safety-revision-service.js':'66b71253c9915c47c83cbc364362bd6f13571cd1cf526439e8d49d1f2d673a99',
  'functions/daily-safety-revision-policy.js':'7aa27bc50d1b4283ca15b460511367caf07436c9cb341ded754b10abc3fd5f2a',
  'functions/daily-safety-revision-signoff-policy.js':'9277e8d3b59e4aca7c7467d0ce05da9706939f204d8c77904c6ac16674fe5147',
  'functions/daily-safety-revision-signer-authorization.js':'240e6cafe14f6efdde0ec2c9797af78e084a4eb30e136c0f186e0f7f143be983',
  'functions/daily-safety-revision-signoff-reader.js':'b7f5d5306be8a142329e1e85e78604ab4df9f967efc336bf09778b063e57ec48',
  'functions/daily-safety-revision-signature-service.js':'17d84869a5539e5e252314030029c76d1e75afea9ce81233e3494a1f74b140ac',
  'functions/daily-safety-revision-linked-identity.js':'7352b560c8bf8937b44222ea7712c70f69509ede8f0fe09a96e29aac2d04b0b9',
  'functions/daily-safety-revision-assignment-records.js':'2bf159539dd2c060c821a76c1a0c401c4a1bbaf3a108daa0401de413719a016c',
  'functions/daily-safety-revision-assignment-service.js':'5d7262fa6448bb0bd83cab13167844b77969d154c24efdc4cbacebc36ba99ab8'
});
const fail=()=>{throw Error('DAILY_REVISION_SOURCE_DENIED');};
function readSource(name){
  if(!Object.hasOwn(REVISION_PINS,name))return fail();const url=new URL(name,root),s=fs.lstatSync(url);
  if(!s.isFile()||s.isSymbolicLink()||s.size>262144)return fail();return fs.readFileSync(url);
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{if(process.argv.length!==3||process.argv[2]!=='--emit-daily-revision-source')fail();console.log(JSON.stringify(buildDailySafetyRevisionSource()));}
  catch{console.log('P8_DAILY_REVISION_SOURCE_FAIL');process.exitCode=1;}
}
export function buildDailySafetyRevisionSource(read=readSource){
  try{
    const pinned=name=>{const b=read(name);if(!Buffer.isBuffer(b)||sha(b)!==REVISION_PINS[name])return fail();return b;};
    pinned('tools/package8-server-pending-source.mjs');
    const base=buildServerPendingSource();if(sha(JSON.stringify(base.manifest))!==BASE)return fail();
    const files={...base.files},manifest=structuredClone(base.manifest);
    const add=(name,body,source,sourceSha256)=>{
      if(Object.hasOwn(files,name))return fail();files[name]=body;
      manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256});
    };
    for(const source of Object.keys(REVISION_PINS).filter(p=>p.startsWith('functions/'))){
      const bytes=pinned(source);let text=bytes.toString('utf8');
      for(const module of ['privileged-auth-policy','activation-mode']){
        const from="require('../functions-employee-link/"+module+"')",to="require('../"+module+"')";
        if(text.includes(from)){
          if(text.split(from).length!==2)return fail();text=text.replace(from,()=>to);
          manifest.requireRewrites.push({source,from,to});
        }
      }
      add('linked-field/'+source.slice(10),text,source,sha(bytes));
    }
    const entry=`'use strict';
const {createDailySafetyRevisionProductionBinding}=require('./linked-field/daily-safety-revision-production-binding');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
// NOT a callable export or activated entry. Trusted composition only.
module.exports=options=>{
  const keys=['db','authApi','now','readActivationMode','Timestamp','FieldValue'];
  const deny=()=>{throw Object.assign(Error('Daily safety revision is unavailable.'),{code:'permission-denied'});};
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const values=Object.fromEntries(keys.map(k=>{
    const d=Object.getOwnPropertyDescriptor(options,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];
  }));
  return createDailySafetyRevisionProductionBinding({...values,canUseLegacyFieldForm});
};
`;
    const factory='daily-safety-revision-inactive.js';add(factory,entry,'GENERATED_FIXED_CLASSIFIER_FACTORY',sha(entry));
    // New modules have a closed local require graph; only built-in crypto is
    // allowed externally. Existing bundle/dependencies are not upgraded.
    for(const name of [factory,...Object.keys(files).filter(p=>p.startsWith('linked-field/daily-safety-revision-'))]){
      for(const spec of inspectLegacyRequires(files[name])){
        if(spec==='node:crypto')continue;if(!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return fail();
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
        if(!path.posix.extname(target))target+='.js';if(!Object.hasOwn(files,target))return fail();
      }
    }
    manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
    manifest.canonicalFiles+=10;
    manifest.scope='INACTIVE_DAILY_REVISION_SOURCE_CLOSURE_ONLY_NO_RUNTIME_QUALIFICATION';
    manifest.revisionFactory=factory;manifest.revisionRulesSha256=buildDailySafetyRevisionRules().sha256;
    manifest.qualification='New 65-file bytes UNQUALIFIED; prior 54-file SDK/Firestore evidence is historical only, not inherited. Main and 17 route names unchanged. Inactive Admin-only audited one-to-one assignments, own-bound attendee/supervisor signatures and read-only confirmation; no completion writer, new endpoint, activation or browser/history integration. Unverified/unmapped names remain held.';
    if(Object.keys(files).length!==65||manifest.files.length!==65||manifest.callableNames.length!==17)return fail();
    return {files,manifest};
  }catch{return fail();}
}
