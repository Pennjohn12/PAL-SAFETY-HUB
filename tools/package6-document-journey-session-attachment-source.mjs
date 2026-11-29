// SOURCE ONLY: extends the existing current owner, keeping one plan/journal
// module instance. No SDK evaluation, generated files, runtime or IO activation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentJourneyCurrentOwnerSource} from './package6-document-journey-current-owner-source.mjs';
import {buildDocumentJourneySessionLoaderSource} from './package6-document-journey-session-loader-source.mjs';
export {CURRENT_JOURNEY_BUNDLE} from './package6-document-journey-current-owner-source.mjs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const once=(s,a,b)=>{if(s.split(a).length!==2)throw Error('P6_SESSION_ATTACHMENT_SHAPE');return s.replace(a,()=>b);};
const pins=Object.freeze({
 'package6-document-flow-runtime-session-observer-source.mjs':'efa31d9fde5a9cb89f04fedb6804c04d12598908c3071d8132375cd5d09d06a4',
 'package6-document-flow-runtime-session-contract.mjs':'a5cb355475e194ba2f07b3f76692e3a79440b24cefbf6a1abe2a0d5b9a575d02',
 'package6-document-session-transport-association-source.mjs':'1ee8dbc29980780edec043cf317738d7a75697ace891010f77aa64c5ff82ebab',
 'package6-document-session-raw-response-source.mjs':'400bcf68fda0b77fbe4017f4a1fb5280fae0b69a8bdf042adb506639fa56db27',
 'package6-document-session-esm-source-guard.mjs':'964ac0a708717f105c6b84ad52745622249778b8b82586528b848cce6cddbe16',
 'package6-retained-source-identity.mjs':'a56f4918f8f240f24415d38ebb47c22f8d0c96b27cf19933c719c7b65bd64109'
});
export function buildDocumentJourneySessionAttachmentSource(){
 const prior=buildDocumentJourneyCurrentOwnerSource(),loader=buildDocumentJourneySessionLoaderSource(),files={...prior.files,...loader.files};
 for(const [name,pin]of Object.entries(pins)){
  const bytes=fs.readFileSync(new URL(name,import.meta.url));if(hash(bytes)!==pin)throw Error('P6_SESSION_ATTACHMENT_PIN');files[name]=bytes.toString('utf8');
 }
 let observer=files['package6-document-flow-runtime-session-observer-source.mjs'];
 observer="import {requireDocumentSessionTransportAssociation} from './package6-document-session-transport-association-source.mjs';\nimport {requireDocumentSessionAuthBinding} from './package6-document-session-auth-source.mjs';\n"+observer;
 observer=once(observer,'export function createDocumentFlowJourneySessionObserverPreparation(options) {',`export function createDocumentFlowJourneySessionObserverPreparation(options) {return createJourney(options);}
// Explicit attachment mode; the old synthetic envelope entry is unchanged.
export function createDocumentFlowJourneyAttachedSessionObserverPreparation(options) {
 if(Object.hasOwn(options,'authBinding')){
  const all=exact(options,['plan','journal','binding','ledger','file','storage','authClient','authorizationId','transport','authBinding']);
  const auth=requireDocumentSessionAuthBinding(all.authBinding);
  for(const k of ['file','storage','authClient','transport'])if(all[k]!==auth[k])throw denied();
  const {authBinding:ignored,...base}=all,observer=createDocumentFlowJourneyAttachedSessionObserverPreparation(base);
  return Object.freeze({run:spec=>auth.run(()=>observer.run(spec)),close(){
    let failure=null;try{auth.close();}catch{failure=denied();}
    try{observer.close();}catch{failure??=denied();}if(failure)throw failure;},
    diagnostic(){const d=observer.diagnostic(),a=auth.diagnostic();return Object.freeze({...d,unsafe:d.unsafe||a.unsafe,modelCompleted:d.modelCompleted&&a.complete,auth:a});}});
 }
 const row=exact(options,['plan','journal','binding','ledger','file','storage','authClient','authorizationId','transport']);
 const transport=requireDocumentSessionTransportAssociation(row.transport);
 const {transport:ignored,...input}=row;return createJourney(input,transport);
}
function createJourney(options,transport=null) {`);
 observer=once(observer,'authorizationId:row.authorizationId},control);','authorizationId:row.authorizationId},control,transport);');
 observer=once(observer,'function createObserver(options,journey=null) {','function createObserver(options,journey=null,transport=null) {');
 observer=once(observer,'    portIdentity(); binding();',`    portIdentity(); binding();
    if(transport&&transport.diagnostic().unsafe) return fail('TRANSPORT_UNHEALTHY');`);
 observer=once(observer,'      const token = contract.observeRequest(snapshot);',`      const token = contract.observeRequest(snapshot);
      if(transport){
        // Exact retained Gaxios default JSON/query serialization, after the
        // existing contract has admitted the immutable raw six-field request.
        const target=new URL(snapshot.url);
        for(const [key,value]of new URLSearchParams(snapshot.params))target.searchParams.append(key,value);
        transport.admitSourceRequest({url:target.href,body:JSON.stringify(snapshot.data)});
      }`);
 observer=once(observer,'contract.observeResponse(token, fakeResponse(response))','contract.observeResponse(token, transport?transport.observeGaxiosResponse(response):fakeResponse(response))');
 observer=once(observer,"      health('SESSION_PENDING'); stage = 'JOURNAL_COMPLETION';",`      if(transport){
        transport.observeFileReturn(result);transport.close();
        const d=transport.diagnostic();
        if(!d.closed||d.unsafe||!d.modelAssociationMatched||!d.modelRequestBytesMatched||!d.modelBodyClosureMatched)
          return fail('TRANSPORT_COMPLETION');
      }
      health('SESSION_PENDING'); stage = 'JOURNAL_COMPLETION';`);
 observer=once(observer,'      windowOpen = false; restore();',`      windowOpen = false;
      if(transport&&!transport.diagnostic().closed)try{transport.close();}catch{closureFailures.push('TRANSPORT_CLOSURE');note('TRANSPORT_CLOSURE');}
      restore();`);
 observer=once(observer,'    close() {if (closed) return; closed = true; if (!modelCompleted)',`    close() {if (closed) return;
      if(transport){try{transport.close();}catch{note('TRANSPORT_CLOSE');throw denied();}
        if(!transport.diagnostic().closed||transport.diagnostic().unsafe){note('TRANSPORT_CLOSE');throw denied();}}
      closed = true; if (!modelCompleted)`);
 observer=once(observer,'      clientFailureLatched: failedClients.has(authClient),','      clientFailureLatched: failedClients.has(authClient), transport:transport?.diagnostic()??null,');
 const entry='package6-document-journey-session-observer.generated.mjs';
 delete files['package6-document-flow-runtime-session-observer-source.mjs'];files[entry]=observer;
 const factory=prior.manifest.factoryEntry;
 files[factory]=`import {createDocumentFlowJourneyAttachedSessionObserverPreparation} from './${entry}';
import {createDocumentJourneySessionLoader} from './${loader.manifest.entry}';
`+once(files[factory],'  createTransport:createDocumentJourneyTransportGuard',`  createSessionObserver:createDocumentFlowJourneyAttachedSessionObserverPreparation,
  createSessionLoader:createDocumentJourneySessionLoader,
  createTransport:createDocumentJourneyTransportGuard`);
 const controller='package6-document-journey-native-controller.mjs';let c=files[controller];
 c=once(c,"'createTransport'];","'createTransport','createSessionObserver'];");
 c=once(c,'let host,ledger,journal,seedJournal,binding,witness,transport,backend,values;', 'let host,ledger,journal,seedJournal,binding,witness,transport,backend,values,session,sessionAttempted=false;');
 c=once(c,' async function validate(){',` function createSessionObserver(input){
  health();if(busy||phase!=='READY'||sessionAttempted)fail('SESSION_ATTACH_ORDER');sessionAttempted=true;
  if(!input||types.isProxy(input)||![Object.prototype,null].includes(Object.getPrototypeOf(input))
    ||![5,6].includes(Reflect.ownKeys(input).length))fail('SESSION_ATTACH_INPUT');
  const fields=Object.fromEntries(['file','storage','authClient','authorizationId','transport'].map(k=>[k,own(input,k)]));
  if(Reflect.ownKeys(input).length===6)fields.authBinding=own(input,'authBinding');
  try{session=f.createSessionObserver({...fields,plan,journal,binding,ledger});health();return session;}
  catch{fail('SESSION_ATTACH');}
 }
 function sessionComplete(){
  const d=session?.diagnostic();
  if(!d||!d.modelCompleted||d.unsafe||!d.transport?.closed||d.transport?.unsafe)fail('SESSION_INCOMPLETE');
 }
 async function validate(){`);
 c=once(c,"busy=true;try{health();await ledger.validate();", "busy=true;try{health();sessionComplete();await ledger.validate();");
 c=once(c,"  // A failed seed leaves",`  if(session){try{session.close();}catch{unsafe=true;closure.push('SESSION');throw deny();}}
  // A failed seed leaves`);
 c=once(c,'return Object.freeze({prepare,validate,close,database()', 'return Object.freeze({prepare,validate,close,createSessionObserver,database()');
 c=once(c,'primary,seedCalls,seedBound,seedPending,ledger:', 'primary,seedCalls,seedBound,seedPending,session:session?.diagnostic()??null,ledger:');
 files[controller]=c;
 const owner='package6-document-journey-native-owned.mjs';
 files[owner]=once(files[owner],'return Object.freeze({prepare,validate,close,database()',`return Object.freeze({prepare,validate,close,createSessionObserver(input){
    scope();if(busy||phase!=='READY')fail('SESSION_ATTACH_ORDER');const value=canonical.createSessionObserver(input);scope();return value;
  },database()`);
 return Object.freeze({files:Object.freeze(files),bundle:prior.bundle,manifest:Object.freeze({...prior.manifest,
  sourceInputs:pins,sessionLoader:loader.manifest,sessionObserverEntry:entry,sessionAttachmentPrepared:true,requestBodyWireProven:false,
  files:Object.freeze(Object.entries(files).map(([name,s])=>Object.freeze({name,bytes:Buffer.byteLength(s),sha256:hash(s)}))),
  missing:Object.freeze(['NATIVE_FILE_AUTH_FETCH_INSTANCE_PROVENANCE','GAXIOS_ALTERNATE_RETRY_AND_AUTH_REFRESH_CONTAINMENT',
    'NATIVE_SOURCE_HOOKS_WIRE_TIMERS_AND_JOURNAL_DURABILITY','ISOLATED_STORAGE_BACKEND_AND_FULL_CURRENT_HOST']),
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
