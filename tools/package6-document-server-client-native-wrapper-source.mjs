// Source generation only. Never invokes the generated wrapper or native ports.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareDocumentServerClientEntrySource} from './package6-document-server-client-entry-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const PINS={
  'package6-document-server-client-entry-source.mjs':'429ad197acc7ad8b5abfde78af02d595d97d9fa91731537d9ef82e5b46c0ffd7',
  'package6-document-server-client-final-report.mjs':'5eba656def54f109c01b4d9fa32cf01a1769c731f8a5e7fd18ff2f20caf13410'
};
function makeRunner(native,scope,entry,decode,isProxy){
  let invoked=false,unsafe=false,writeAttempted=false,writeAcknowledged=false,callbacks=0,writePending=false;
  const denied=code=>Error('P6_DOCUMENT_CLIENT_NATIVE_WRAPPER_'+code);
  const fail=code=>{unsafe=true;throw denied(code);};
  function own(value,key){if(!value||isProxy(value))return fail('SHAPE');const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))return fail('SHAPE');return d.value;}
  function field(value,key){for(let n=0;value!==null&&n<8;n++,value=Object.getPrototypeOf(value)){
    if(!value||isProxy(value))return fail('SHAPE');const d=Object.getOwnPropertyDescriptor(value,key);if(d){if(!Object.hasOwn(d,'value'))return fail('SHAPE');return d.value;}
  }return fail('SHAPE');}
  const p=native.process;
  async function run(input){
    if(invoked)return fail('ALREADY_INVOKED');invoked=true;
    if(!input||isProxy(input)||Reflect.ownKeys(input).length!==2)return fail('INPUT');
    const pid=own(input,'expectedProcessId'),assertOwner=own(input,'assertOwnedProcess');
    if(!Number.isSafeInteger(pid)||pid<1||pid>4294967295||typeof assertOwner!=='function'||isProxy(assertOwner))return fail('INPUT');
    const association=Object.freeze({nonce:scope.nonce,startedAtMs:scope.startedAtMs,processId:pid,parentProcessId:scope.expectedParentProcessId});
    function owned(){
      const stamp=native.now();
      if(unsafe||!Number.isSafeInteger(stamp)||stamp<scope.startedAtMs||stamp>=scope.startedAtMs+240000||
        own(p,'pid')!==pid||own(p,'ppid')!==scope.expectedParentProcessId||assertOwner(association)!==true)return fail('ASSOCIATION');
      return true;
    }
    owned();
    if(own(p,'connected')!==true)return fail('IPC_NOT_CONNECTED');
    for(const name of ['send','disconnect','on','removeListener','listeners'])if(typeof field(p,name)!=='function')return fail('IPC_SHAPE');
    const env=own(p,'env');
    for(const name of ['NODE_OPTIONS','NODE_PATH','NODE_USE_ENV_PROXY','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_TOKEN',
      'FIREBASE_CONFIG','FIREBASE_AUTH_EMULATOR_HOST','FIREBASE_APP_CHECK_DEBUG_TOKEN','FIREBASE_APPCHECK_DEBUG_TOKEN',
      '__FIREBASE_DEFAULTS__','FIREBASE_DEFAULTS','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy']){
      if(isProxy(env))return fail('ENV');const d=Object.getOwnPropertyDescriptor(env,name);
      if(d&&(!Object.hasOwn(d,'value')||d.value!==undefined&&d.value!==''))return fail('ENV');
    }
    // process.stdout is a documented lazy native accessor. It is evaluated only
    // after owner association, never while generating/importing this source.
    const stdout=native.stdout();
    if(isProxy(stdout)||field(stdout,'fd')!==1)return fail('STDOUT_SHAPE');
    const methods=Object.fromEntries(['write','on','removeListener','listeners'].map(k=>[k,field(stdout,k)]));
    if(Object.values(methods).some(fn=>typeof fn!=='function'||isProxy(fn)))return fail('STDOUT_SHAPE');
    const call=(key,...args)=>Reflect.apply(methods[key],stdout,args);
    const stable=()=>{for(const [k,v]of Object.entries(methods))if(field(stdout,k)!==v)return fail('STDOUT_CHANGED');};
    let rejectWrite=null,listener=false,primary,result,runTimer;
    const streamError=()=>{unsafe=true;if(rejectWrite)rejectWrite(denied('STDOUT_ERROR'));};
    const check=()=>{owned();stable();if(listener&&call('listeners','error').filter(v=>v===streamError).length!==1)return fail('STDOUT_LISTENER');};
    async function writeResult(encoded){
      check();if(writeAttempted)return fail('SECOND_WRITE');writeAttempted=true;
      if(own(p,'connected')!==false||typeof encoded!=='string')return fail('WRITE_ORDER');
      const buffer=Buffer.from(encoded,'utf8');if(!buffer.length||buffer.length>2048)return fail('REPORT_CAP');
      // Reuse canonical decoder as a local format check only. This finish() is
      // NOT owner-observed stdout EOF and earns no process/pipe identity credit.
      const decoder=decode({nonce:scope.nonce,processId:pid,startedAtMs:scope.startedAtMs});decoder.push(buffer);decoder.finish();
      writePending=true;
      let timer;
      try{
        await new Promise((resolve,reject)=>{
          rejectWrite=reject;let returned=false,ack=false,settlementQueued=false;
          const settle=()=>{if(!returned||!ack||settlementQueued)return;settlementQueued=true;
            native.microtask(()=>{try{check();if(callbacks!==1)return fail('ACK_COUNT');resolve();}catch(error){reject(error);}});};
          timer=native.setTimer(()=>{unsafe=true;reject(denied('WRITE_TIMEOUT'));},Math.min(15000,scope.startedAtMs+240000-native.now()));
          const callback=(...args)=>{
            callbacks++;
            // A duplicate after settlement can only poison diagnostics. Promise
            // resolution and already-written bytes cannot be retroactively revoked.
            // Native Writable callback has only an optional error, never bytesWritten.
            if(callbacks!==1||args.length>1||args.length===1&&args[0]!==undefined&&args[0]!==null){unsafe=true;reject(denied('WRITE_CALLBACK'));return;}
            if(!writePending){unsafe=true;reject(denied('LATE_WRITE_CALLBACK'));return;}
            ack=true;settle();
          };
          try{const accepted=call('write',encoded,'utf8',callback);
            if(typeof accepted!=='boolean'){unsafe=true;reject(denied('WRITE_RESULT'));return;}
            // false is backpressure, not a partial acknowledgement or a retry permit.
            returned=true;settle();
          }catch(error){unsafe=true;reject(denied('WRITE_THROW'));}
        });
        check();writeAcknowledged=true;
        // Count describes the one submitted UTF-8 chunk, not observed native bytes.
        return Object.freeze({written:true,bytes:buffer.length});
      }finally{writePending=false;rejectWrite=null;if(timer!==undefined)native.clearTimer(timer);}
    }
    try{
      call('on','error',streamError);listener=true;check();
      const work=entry({processId:pid,assertOwnedProcess:actual=>{
        if(own(actual,'nonce')!==scope.nonce||own(actual,'startedAtMs')!==scope.startedAtMs||own(actual,'processId')!==pid)return fail('ENTRY_ASSOCIATION');return owned();},
        ports:native.ports,channel:p,global:native.global,env,now:native.now,setTimer:native.setTimer,clearTimer:native.clearTimer,
        registerHooks:native.registerHooks,importModule:native.importModule,writeResult});
      result=await Promise.race([work,new Promise((_,reject)=>{
        runTimer=native.setTimer(()=>{unsafe=true;const error=denied('RUN_TIMEOUT');if(rejectWrite)rejectWrite(error);reject(error);},
          Math.max(0,scope.startedAtMs+240000-native.now()));
      })]);
      check();if(!writeAttempted||!writeAcknowledged||callbacks!==1||writePending||own(p,'connected')!==false)return fail('INCOMPLETE');
    }catch(error){primary=error;}
    finally{if(runTimer!==undefined)native.clearTimer(runTimer);}
    const closure=[];
    try{stable();if(listener){call('removeListener','error',streamError);listener=false;if(call('listeners','error').includes(streamError))return fail('LISTENER_REMAINS');}}catch(error){closure.push(error);}
    if(unsafe&&!primary)closure.push(denied('UNSAFE'));
    if(primary||closure.length)throw new AggregateError([...(primary?[primary]:[]),...closure],'P6_DOCUMENT_CLIENT_NATIVE_WRAPPER_FAILED',{cause:primary});
    return result;
  }
  return Object.freeze({run,diagnostic:()=>Object.freeze({invoked,unsafe,writeAttempted,writeAcknowledged,callbacks,writePending,
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,transportShutdownProven:false,processShutdownProven:false})});
}
export function prepareDocumentServerClientNativeWrapperSource({nonce,startedAtMs,expectedParentProcessId}){
  if(!Number.isSafeInteger(expectedParentProcessId)||expectedParentProcessId<1||expectedParentProcessId>4294967295)throw Error('P6_DOCUMENT_CLIENT_NATIVE_WRAPPER_SCOPE');
  const inputs=Object.entries(PINS).map(([name,pin])=>{const url=new URL(name,import.meta.url),b=fs.readFileSync(url);if(hash(b)!==pin)throw Error('P6_DOCUMENT_CLIENT_NATIVE_WRAPPER_SOURCE_DRIFT');return {url:url.href,bytes:b.length,sha256:pin};});
  const prepared=prepareDocumentServerClientEntrySource({nonce,startedAtMs});
  const scope={nonce,startedAtMs,expectedParentProcessId};
  const source=`// PREPARED ONLY: no invocation, hooks, stdout or SDK work at import.\nimport net from 'node:net';\nimport tls from 'node:tls';\nimport dns from 'node:dns';\nimport dnsPromises from 'node:dns/promises';\nimport dgram from 'node:dgram';\nimport child from 'node:child_process';\nimport workers from 'node:worker_threads';\nimport process from 'node:process';\nimport {types} from 'node:util';\nimport {registerHooks,syncBuiltinESMExports} from 'node:module';\nimport {runDocumentServerClientEntry} from './client-entry.mjs';\nimport {createDocumentServerClientFinalDecoder} from ${JSON.stringify(inputs[1].url)};\nconst makeRunner=${makeRunner.toString()};\nconst native={process,global:globalThis,stdout:()=>process.stdout,now:Date.now,setTimer:setTimeout,clearTimer:clearTimeout,microtask:queueMicrotask,registerHooks,importModule:url=>import(url),ports:{net,tls,dns,dnsPromises,dgram,child,workers,global:globalThis,sync:syncBuiltinESMExports}};\nconst runner=makeRunner(native,${JSON.stringify(scope)},runDocumentServerClientEntry,createDocumentServerClientFinalDecoder,types.isProxy);\nexport const runDocumentServerClientNativeWrapper=runner.run;\nexport const nativeWrapperDiagnostic=runner.diagnostic;\n`;
  return Object.freeze({files:Object.freeze({...prepared.files,'client-native-wrapper.mjs':source}),manifest:Object.freeze({scope:'ONE_SOURCE_ONLY_NATIVE_CLIENT_WRAPPER',...scope,
    entry:prepared.manifest,inputs:Object.freeze(inputs.map(Object.freeze)),generatedFiles:Object.freeze([...prepared.manifest.generatedFiles,Object.freeze({name:'client-native-wrapper.mjs',bytes:Buffer.byteLength(source),sha256:hash(source)})]),
    invocations:1,stdoutWriteCalls:1,stdoutMaxBytes:2048,stdoutCallbackTimeoutMs:15000,
    acknowledgement:'SUBMITTED_UTF8_CHUNK_CALLBACK_ONLY_NOT_NATIVE_BYTE_COUNT_OR_EOF',
    prerequisites:Object.freeze(['FRESH_EXACT_EXECUTION_APPROVAL','PINNED_NODE_AND_GENERATED_CLOSURE','EMPTY_NODE_OPTIONS_AND_PROXY_AUTH_DEFAULTS',
      'OWNER_VERIFIED_KERNEL_JOB_PROCESS_PARENT_AND_PRIVATE_IPC_STDOUT_ASSOCIATION_BEFORE_INVOKE','OWNED_JSON_PROCESS_IPC_CONNECTED_NO_RESEND',
      'OWNER_CAPTURE_AT_MOST_2048_STDOUT_BYTES_AND_OBSERVE_EOF_AFTER_IPC_DISCONNECT',
      'OWNER_BOOTSTRAP_RECHECK_STICKY_DIAGNOSTIC_BEFORE_EXIT_AND_PARENT_REQUIRE_OBSERVED_OWNED_EXIT',
      'OWNER_KERNEL_PROCESS_AND_TRANSPORT_SHUTDOWN_PROOF']),
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,transportShutdownProven:false,processShutdownProven:false})});
}
