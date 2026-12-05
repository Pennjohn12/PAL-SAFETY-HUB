// Offline model or separately guarded real-SDK use only. No SDK imports here.
import path from 'node:path';
import {createHash} from 'node:crypto';
import {buildDailySafetyRevisionSource} from './package8-daily-safety-revision-source.mjs';
import {buildServerPendingSource} from './package8-server-pending-source.mjs';
import {qualifyServerPendingCandidate} from './package8-server-pending-sdk-qualifier.mjs';
const deny=()=>{throw Error('P8_DAILY_REVISION_SDK_DENIED');};
const sha=b=>createHash('sha256').update(b).digest('hex');
export async function qualifyDailySafetyRevisionCandidate({files,manifest,external}){
  const expected=buildDailySafetyRevisionSource();
  if(JSON.stringify(manifest)!==JSON.stringify(expected.manifest)||!files||Object.keys(files).length!==65)return deny();
  for(const row of manifest.files)if(!Object.hasOwn(files,row.path)||typeof files[row.path]!=='string'||sha(files[row.path])!==row.sha256||Buffer.byteLength(files[row.path])!==row.bytes)return deny();
  // Reuse the already-reviewed disabled endpoint qualifier for the untouched
  // original54 files. No old result is transferred to the new factory.
  const base=buildServerPendingSource();for(const [p,s]of Object.entries(base.files))if(files[p]!==s)return deny();
  await qualifyServerPendingCandidate({...base,external});
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;if(!Object.hasOwn(files,name))return deny();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else if(name.endsWith('.js'))new Function('module','exports','require',files[name])(module,module.exports,spec=>{
      if(spec==='node:crypto')return external['node:crypto'];
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target==='..'||target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';return load(target);
    });else return deny();return module.exports;
  }
  const factory=load(manifest.revisionFactory),sdk=external['firebase-admin/firestore'];let attempts=0,bodyReads=0;
  const forbidden=()=>{attempts++;return deny();};
  const service=factory({db:{doc:forbidden,collection:forbidden,runTransaction:forbidden},authApi:{getUser:forbidden},
    now:forbidden,readActivationMode:()=> 'disabled',Timestamp:sdk.Timestamp,FieldValue:sdk.FieldValue});
  const messages={assignRevisionAttendee:'Daily safety attendee assignment is unavailable.',authorizeStoredSignerInTransaction:'Daily safety signoff is unavailable.',
    createRevision:'Daily safety revision is unavailable.',getBase:'Daily safety revision is unavailable.',reconcile:'Daily safety revision is unavailable.',
    reconcileRevisionAttendeeAssignment:'Daily safety attendee assignment is unavailable.',reconcileRevisionSignature:'Daily safety signature is unavailable.',signRevision:'Daily safety signature is unavailable.'};
  if(JSON.stringify(Object.keys(service).sort())!==JSON.stringify(Object.keys(messages).sort()))return deny();
  const request=Object.defineProperty({},'data',{enumerable:true,get(){bodyReads++;return deny();}});
  for(const [name,message]of Object.entries(messages)){
    if(typeof service[name]!=='function')return deny();let blocked=false;
    try{if(name==='authorizeStoredSignerInTransaction')await service[name]({get:forbidden},{},request);else await service[name](request);}
    catch(e){const code=Object.getOwnPropertyDescriptor(e??{},'code'),text=Object.getOwnPropertyDescriptor(e??{},'message');
      blocked=code?.value==='permission-denied'&&text?.value===message;}
    if(!blocked)return deny();
  }
  if(attempts!==0||bodyReads!==0)return deny();return Object.freeze({exports:17,revisionMethods:8,requestAttempts:0,bodyReads:0});
}
