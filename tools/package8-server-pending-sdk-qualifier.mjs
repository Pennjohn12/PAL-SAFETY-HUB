// Separate inactive54-file/17-route qualifier; old qualifiers unchanged.
// External dependencies must be supplied ONLY by an explicitly guarded runner.
import path from 'node:path';
import {createHash} from 'node:crypto';
const PENDING=new Set(['prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1']);
const SA='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';
const NEW=new Set(['changeIncidentReviewerV1','getLinkedEmployeeFieldRecordV1','listLinkedEmployeeFieldHistoryV1','getIncidentReviewerAssignmentStatusV1','listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1']);
const OLD=['approveEmployeeLinkV1','createEmployeeLinkPendingV1','getMyLinkedEmployeeCenterV2','relinkEmployeeIdentityV1',
  'resumeMyEmployeeLinkOperationV1','revokeEmployeeLinkV1','submitLinkedEmployeeFieldFormV2'];
const EXTERNAL=new Set(['node:crypto','firebase-admin','firebase-admin/firestore','firebase-admin/auth','firebase-admin/storage',
  'firebase-functions/v2/https','firebase-functions/params']);
const deny=()=>{throw Error('P8_ORDINARY_HISTORY_SDK_DENIED');};
const sha=b=>createHash('sha256').update(b).digest('hex');
export async function qualifyServerPendingCandidate({files,manifest,external}){
  const count=54,exportsCount=17;
  const expected=[...OLD,...NEW,'reconcileLinkedEmployeeFieldSubmissionV1',...PENDING].sort();
  if(!files||!manifest||!external||manifest.files?.length!==count||Object.keys(files).length!==count||
    JSON.stringify(manifest.callableNames)!==JSON.stringify(expected))return deny();
  const names=new Set();
  for(const row of manifest.files){
    if(typeof row.path!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(row.path)||path.posix.normalize(row.path)!==row.path||
      row.path.split('/').some(p=>p==='.'||p==='..')||names.has(row.path)||!Object.hasOwn(files,row.path)||typeof files[row.path]!=='string'||
      Buffer.byteLength(files[row.path])!==row.bytes||sha(files[row.path])!==row.sha256)return deny();names.add(row.path);
  }
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!names.has(name))return deny();const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else if(name.endsWith('.js')){
      const local=spec=>{
        if(EXTERNAL.has(spec)){if(!Object.hasOwn(external,spec))return deny();return external[spec];}
        if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
        if(target==='..'||target.startsWith('../')||target.startsWith('/'))return deny();
        if(!path.posix.extname(target))target+='.js';return load(target);
      };
      new Function('require','module','exports',files[name])(local,module,module.exports);
    }else return deny();return module.exports;
  }
  if(JSON.parse(files['package.json']).main!=='linked-field-candidate.js')return deny();
  const functions=load('linked-field-candidate.js');
  if(JSON.stringify(Object.keys(functions).sort())!==JSON.stringify(manifest.callableNames))return deny();
  const {HttpsError}=external['firebase-functions/v2/https'];
  const parameter=external['firebase-functions/params'].defineString('PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT');
  let bodyReads=0;
  for(const [name,fn] of Object.entries(functions)){
    const e=fn.__endpoint;
    if(typeof fn!=='function'||typeof fn.run!=='function'||e?.platform!=='gcfv2'||JSON.stringify(e.region)!=='["us-central1"]'||
      e.timeoutSeconds!==30||e.availableMemoryMb!==256||e.minInstances!==0||e.maxInstances!==1||e.concurrency!==1||e.cpu!==1||
      !e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length!==0)return deny();
    const ordinary=['listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1'].includes(name);
    if(ordinary){if(JSON.stringify(e.secretEnvironmentVariables)!=='[{"key":"PAL_ORDINARY_HISTORY_CURSOR_KEY"}]')return deny();}
    else if(e.secretEnvironmentVariables!==undefined)return deny();
    if(PENDING.has(name)||NEW.has(name)||name==='submitLinkedEmployeeFieldFormV2'||name==='reconcileLinkedEmployeeFieldSubmissionV1'){if(e.serviceAccountEmail!==SA)return deny();}
    else{
      const value=e.serviceAccountEmail,d=value&&Object.getOwnPropertyDescriptor(value,'name'),options=value&&Object.getOwnPropertyDescriptor(value,'options');
      if(!value||Object.getPrototypeOf(value)!==Object.getPrototypeOf(parameter)||!d||!Object.hasOwn(d,'value')||
        d.value!=='PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT'||!options||!Object.hasOwn(options,'value')||!options.value||
        Object.getPrototypeOf(options.value)!==Object.prototype||Reflect.ownKeys(options.value).length!==0||
        Reflect.ownKeys(value).length!==2||parameter.value.call(value)!==SA)return deny();
    }
    const request={auth:{uid:'synthetic-disabled-server'}};
    Object.defineProperty(request,'data',{enumerable:true,get(){bodyReads++;return deny();}});
    for(const [input,code,message] of [[{},'unauthenticated','Authentication required.'],
      [request,'failed-precondition','Employee-link state is not eligible.']]){
      let blocked=false;try{await fn.run(input);}catch(error){blocked=error instanceof HttpsError&&error.code===code&&error.message===message;}
      if(!blocked)return deny();
    }
  }
  if(bodyReads!==0)return deny();return Object.freeze({exports:exportsCount,bodyReads:0});
}
