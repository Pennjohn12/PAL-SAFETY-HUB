// Source-only composition. Returns two strings; no SDK, hooks, IPC, output file,
// socket or process is created here. A separately approved owner supplies ports.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareDocumentServerClientNetworkSource} from './package6-document-server-client-network-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_CLIENT_ENTRY_SOURCE_DENIED');};
const PINS=Object.freeze({
  'package6-document-server-client-worker-source.mjs':'5f668eb2afda35552f979ad5e9366f86b08b2d8d8cb687e207bd56f625bea92c',
  'package6-document-server-client-worker-ipc.mjs':'ff9e0f16080d591014e5a39ffe9f81e42cc782272f930f16697dbc4df0925b66',
  'package6-document-server-client-native-source.mjs':'b668a09481dd16248ea3ea1a610c56f23abdeacc55ab7d9bf440907e60a0653d'
});
const freeze=v=>{if(v&&typeof v==='object'){for(const x of Object.values(v))freeze(x);Object.freeze(v);}return v;};
export function prepareDocumentServerClientEntrySource({startedAtMs,nonce}){
  if(!/^[a-f0-9]{32}$/.test(nonce)||!Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-600000)deny();
  const inputs=Object.entries(PINS).map(([name,pin])=>{
    const url=new URL(name,import.meta.url),s=fs.lstatSync(url),b=fs.readFileSync(url);
    if(!s.isFile()||s.isSymbolicLink()||s.size!==b.length||hash(b)!==pin)deny();
    return {url:url.href,bytes:b.length,sha256:pin};
  });
  const network=prepareDocumentServerClientNetworkSource({startedAtMs});
  const source=`// GENERATED PREPARATION ONLY. No automatic invocation. No live port defaults.
import {types} from 'node:util';
import {runDocumentServerClientWorker} from ${JSON.stringify(inputs[0].url)};
import {createDocumentServerClientWorkerIpc} from ${JSON.stringify(inputs[1].url)};
import {prepareDocumentServerClientNativeSource,assertDocumentClientDefaultsAbsent} from ${JSON.stringify(inputs[2].url)};
import {installDocumentServerClientNetworkGuard} from './client-network.mjs';
const NONCE=${JSON.stringify(nonce)},START=${startedAtMs},MAX_REPORT=2048;
let invoked=false;
const denied=code=>Object.assign(Error('P6_DOCUMENT_CLIENT_ENTRY_'+code),{code});
function own(object,key){
  if(!object||types.isProxy(object))throw denied('INPUT');
  const d=Object.getOwnPropertyDescriptor(object,key);
  if(!d||!Object.hasOwn(d,'value'))throw denied('INPUT');return d.value;
}
export async function runDocumentServerClientEntry(input){
  if(invoked)throw denied('ALREADY_INVOKED');invoked=true;
  const names=['processId','assertOwnedProcess','ports','channel','global','env','now','setTimer','clearTimer','registerHooks','importModule','writeResult'];
  const p=Object.fromEntries(names.map(name=>[name,own(input,name)]));
  if(!Number.isSafeInteger(p.processId)||p.processId<1||p.processId>4294967295||
    names.filter(name=>!['processId','ports','channel','global','env'].includes(name)).some(name=>typeof p[name]!=='function'||types.isProxy(p[name]))||
    own(p.ports,'global')!==p.global)throw denied('INPUT');
  const association=Object.freeze({nonce:NONCE,processId:p.processId,startedAtMs:START});
  const owned=()=>{const now=p.now();if(!Number.isSafeInteger(now)||now<START||now>=START+240000||p.assertOwnedProcess(association)!==true)throw denied('OWNERSHIP');};
  owned(); // No final write or hook installation if this is not the owned process.
  let guard,ipc,result,primary,phase='NETWORK_INSTALL';const closure=[];
  try{
    guard=installDocumentServerClientNetworkGuard({ports:p.ports});
    phase='SOURCE_PREFLIGHT';assertDocumentClientDefaultsAbsent({global:p.global,env:p.env});
    const source=prepareDocumentServerClientNativeSource();
    owned();if(guard.assertCurrent()!==true)throw denied('NETWORK');
    phase='IPC_INSTALL';ipc=createDocumentServerClientWorkerIpc({channel:p.channel,nonce:NONCE,startedAtMs:START,
      now:p.now,setTimer:p.setTimer,clearTimer:p.clearTimer});
    phase='WORKER';result=await runDocumentServerClientWorker({source,importModule:p.importModule,registerHooks:p.registerHooks,ipc,
      nonce:NONCE,startedAtMs:START,global:p.global,env:p.env,assertNetworkGuard:()=>{owned();return guard.assertCurrent();},now:p.now});
    phase='COMPLETION';owned();if(guard.assertComplete()!==true||result.pairedReceipts!==8||result.driver.attempted!==8||
      result.driver.matched!==8||result.driver.appDisposed!==true)throw denied('INCOMPLETE');
  }catch(error){primary=error;}
  finally{
    // Worker also closes this adapter. close() is idempotent and never resends.
    if(ipc)try{await ipc.close();const d=ipc.diagnostic();if(d.state!=='CLOSED'||d.pending||d.outstandingSendCallbacks||!d.disconnectObserved)throw denied('IPC');}
      catch{closure.push('IPC_CLOSE');}
    if(guard)try{guard.close();}catch{closure.push('NETWORK_CLOSE');}
  }
  try{owned();}catch{closure.push('PROCESS_ASSOCIATION');}
  const report=Object.freeze({version:1,type:'P6_DOCUMENT_CLIENT_FINAL',...association,
    state:primary||closure.length?'FAILED':'COMPLETED_SOURCE_CONTRACT',phase:primary?phase:null,
    pairedReceipts:result?.pairedReceipts??0,driverAttempted:result?.driver?.attempted??0,
    driverMatched:result?.driver?.matched??0,appDisposed:result?.driver?.appDisposed===true,
    ipcClosed:!!ipc&&!closure.includes('IPC_CLOSE'),networkRestored:!!guard&&!closure.includes('NETWORK_CLOSE'),
    closureFailures:Object.freeze(closure),nativeQualified:false,executionReady:false,ownershipCredit:false,
    cleanupReady:false,transportShutdownProven:false,processShutdownProven:false});
  const encoded=JSON.stringify(report)+'\\n',bytes=Buffer.byteLength(encoded);
  if(bytes>MAX_REPORT)throw denied('REPORT_CAP');
  // The owner supplies one bounded stdout write with an acknowledged byte count.
  // Never send the final report through IPC or retry an uncertain stdout write.
  let written;
  try{written=await p.writeResult(encoded);if(own(written,'written')!==true||own(written,'bytes')!==bytes)throw denied('REPORT_ACK');}
  catch(error){throw new AggregateError([...(primary?[primary]:[]),error], 'P6_DOCUMENT_CLIENT_ENTRY_REPORT_UNCERTAIN',{cause:primary??error});}
  if(primary||closure.length)throw new AggregateError([...(primary?[primary]:[]),...closure.map(denied)],'P6_DOCUMENT_CLIENT_ENTRY_FAILED',{cause:primary});
  return report;
}
`;
  return freeze({files:{'client-network.mjs':network.source,'client-entry.mjs':source},manifest:{
    scope:'ONE_OWNED_CLIENT_ENTRY_SOURCE_ONLY',nonce,startedAtMs,notAfterMs:startedAtMs+240000,
    generatedFiles:[{name:'client-network.mjs',bytes:Buffer.byteLength(network.source),sha256:hash(network.source)},
      {name:'client-entry.mjs',bytes:Buffer.byteLength(source),sha256:hash(source)}],
    inputs,network:network.manifest,finalChannel:'ONE_SUPERVISOR_OWNED_STDOUT_WRITE_AFTER_IPC_CLOSE',finalMaxBytes:2048,
    invocations:1,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
    missing:['QUALIFIED_NATIVE_PORTS_AND_SOURCE_CLOSURE','SUPERVISOR_NONCE_PROCESS_STDOUT_ASSOCIATION',
      'EXACT_ISOLATED_SERVER_BACKEND','NATIVE_TRANSPORT_AND_PROCESS_SHUTDOWN','FRESH_EXACT_EXECUTION_APPROVAL']}});
}
