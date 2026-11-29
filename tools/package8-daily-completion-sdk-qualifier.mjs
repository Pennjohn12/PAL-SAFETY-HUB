// Dependency-free model OR separately guarded real-SDK use. No SDK imports.
import path from 'node:path';
import {createHash} from 'node:crypto';
import {buildDailyCompletionSource} from './package8-daily-completion-source.mjs';
import {buildDailySafetyRevisionSource} from './package8-daily-safety-revision-source.mjs';
import {qualifyDailySafetyRevisionCandidate} from './package8-daily-safety-revision-sdk-qualifier.mjs';
const deny=()=>{throw Error('P8_DAILY_COMPLETION_SDK_DENIED');};
const sha=b=>createHash('sha256').update(b).digest('hex');
export async function qualifyDailyCompletionCandidate({files,manifest,external}){
  const expected=buildDailyCompletionSource();
  if(JSON.stringify(manifest)!==JSON.stringify(expected.manifest)||!files||Object.keys(files).length!==69)return deny();
  for(const row of manifest.files)if(!Object.hasOwn(files,row.path)||typeof files[row.path]!=='string'
    ||Buffer.byteLength(files[row.path])!==row.bytes||sha(files[row.path])!==row.sha256)return deny();
  const base=buildDailySafetyRevisionSource();for(const [p,s]of Object.entries(base.files))if(files[p]!==s)return deny();
  await qualifyDailySafetyRevisionCandidate({...base,external});
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;if(!Object.hasOwn(files,name))return deny();const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else if(name.endsWith('.js'))new Function('module','exports','require',files[name])(module,module.exports,spec=>{
      if(spec==='node:crypto')return external['node:crypto'];
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let p=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(p==='..'||p.startsWith('../')||p.startsWith('/'))return deny();
      if(!path.posix.extname(p))p+='.js';return load(p);
    });else return deny();return module.exports;
  }
  const sdk=external['firebase-admin/firestore'];let attempts=0,bodyReads=0;
  const blocked=()=>{attempts++;return deny();};
  const service=load(manifest.completionFactory)({db:{doc:blocked,collection:blocked,runTransaction:blocked},authApi:{getUser:blocked},
    now:blocked,readActivationMode:()=> 'disabled',Timestamp:sdk.Timestamp,FieldValue:sdk.FieldValue});
  const messages={assignRevisionAttendee:'Daily safety attendee assignment is unavailable.',authorizeStoredSignerInTransaction:'Daily safety signoff is unavailable.',
    createRevision:'Daily safety revision is unavailable.',getBase:'Daily safety revision is unavailable.',reconcile:'Daily safety revision is unavailable.',
    reconcileRevisionAttendeeAssignment:'Daily safety attendee assignment is unavailable.',reconcileRevisionSignature:'Daily safety signature is unavailable.',
    signRevision:'Daily safety signature is unavailable.',finalizeRevision:'Daily safety completion is unavailable.',reconcileRevisionCompletion:'Daily safety completion is unavailable.'};
  if(JSON.stringify(Object.keys(service).sort())!==JSON.stringify(Object.keys(messages).sort()))return deny();
  const request=Object.defineProperty({},'data',{enumerable:true,get(){bodyReads++;return deny();}});
  for(const [name,message]of Object.entries(messages)){
    if(typeof service[name]!=='function')return deny();let denied=false;
    try{await(name==='authorizeStoredSignerInTransaction'?service[name]({}, {},request):service[name](request));}
    catch(e){denied=Object.getOwnPropertyDescriptor(e??{},'code')?.value==='permission-denied'&&Object.getOwnPropertyDescriptor(e??{},'message')?.value===message;}
    if(!denied)return deny();
  }
  if(attempts!==0||bodyReads!==0)return deny();return Object.freeze({exports:17,internalMethods:10,requestAttempts:0,bodyReads:0});
}
