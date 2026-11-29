// Inert per-owned-client transport preparation. No SDK loading or network IO.
// Hooks must be installed before the first read in a fresh, separately admitted
// process. Immutable per-instance guards remain terminal after close.
import {createHash} from 'node:crypto';
import {types} from 'node:util';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
export const INTAKE_TRANSPORT_SOURCE_PINS=Object.freeze({
  index:[70308,'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096'],
  reader:[7032,'1e21ba2a5fa9c018a767f98fcd4b87c9062b133cbbd9d694cb23926b26755ad4'],
  gax:[29648,'28ed9c7adf44fb52581d1d53f9339b69e39e6fbd131785ed8d18187f2d81572a'],
  grpcRetry:[30262,'f20d564e665593ffabbe6c65622affd71bcdf6b2a7594bae1933a1e5b24fe04b'],
  grpcOptions:[2663,'b313ae24468580e2e6a9d9157102a5c4e017407c6f5335486fa88a42d45a2ed3']
});
for(const value of Object.values(INTAKE_TRANSPORT_SOURCE_PINS))Object.freeze(value);
const denied=()=>Object.assign(Error('P6_INTAKE_TRANSPORT_DENIED'),{code:9}); // permanent FAILED_PRECONDITION
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function field(v,k){for(let n=0;v&&n<8;n++,v=Object.getPrototypeOf(v)){if(types.isProxy(v))throw denied();if(Object.hasOwn(v,k))return own(v,k);}throw denied();}
const hash=b=>createHash('sha256').update(b).digest('hex');
export function reviewIntakeTransportSources(sources){
  for(const [key,[bytes,pin]]of Object.entries(INTAKE_TRANSPORT_SOURCE_PINS)){
    const value=own(sources,key);if(!Buffer.isBuffer(value)||value.length!==bytes||hash(value)!==pin)throw denied();
  }
  const index=sources.index.toString('utf8');
  function method(start,end){const a=index.indexOf(start),b=index.indexOf(end,a+start.length);if(a<0||b<=a||index.indexOf(start,a+start.length)!==-1)throw denied();return index.slice(a,b).trim();}
  return Object.freeze({
    callOptionsSource:method('    createCallOptions(methodName, retryCodes) {','\n    /**'),
    retrySource:method('    async _retry(methodName, requestTag, func) {','\n    /**'),
    nativeQualified:false,executionReady:false,
    findings:Object.freeze(['GAX per-call retry:null overrides configured retry codes, including batch.commit override',
      'grpc.enable_retries=0 selects NO_RETRY and returns before transparent retry handling',
      'requestStream has a separate Firestore _retry loop; DocumentReader may restart a partially read nontransaction stream'])
  });
}
export function createDocumentIntakeTransportGuard({db,startedAtMs,assertScope,now}){
  const manifest=createDocumentServerClientIntakeFixture({startedAtMs}).manifest;
  if(typeof assertScope!=='function'||typeof now!=='function'||types.isProxy(db))throw denied();
  const names=['createCallOptions','_retry','requestStream'],proto=Object.getPrototypeOf(db);
  const original=Object.fromEntries(names.map(key=>{
    if(Object.hasOwn(db,key))throw denied();const value=field(proto,key);if(typeof value!=='function'||types.isProxy(value))throw denied();return[key,value];
  }));
  const settings=own(db,'_settings'),grpcOptions=own(settings,'grpcOptions');
  if(own(grpcOptions,'grpc.enable_retries')!==0)throw denied();
  const streams=new Set(),tags=new Set(),activeReads=new Map();let unsafe=false,installed=false,closed=false,pending=0,readCalls=0,optionCalls=0,blockedRetries=0,primary=null;
  const failures=[];
  function fail(code){unsafe=true;primary??=code;throw denied();}
  function state(){
    const stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=manifest.notAfterMs||assertScope()!==true)fail('SCOPE');
    if(own(db,'_settings')!==settings||own(settings,'grpcOptions')!==grpcOptions||own(grpcOptions,'grpc.enable_retries')!==0)fail('CHANNEL_SETTINGS');
    for(const name of names){if(field(proto,name)!==original[name]||installed&&own(db,name)!==hooks[name])fail('HOOK_DRIFT');}
  }
  function method(name){if(!['commit','rollback','batchGetDocuments'].includes(name))fail('METHOD');}
  const hooks={
    createCallOptions(name){
      state();if(this!==db)fail('RECEIVER');method(name);if(++optionCalls>22)fail('CALL_CAP');
      // Preserve native routing/custom headers; omit the upstream retryCodes
      // argument and use the supported GAX null override on this exact call.
      const value=Reflect.apply(original.createCallOptions,db,[name]);state();
      if(!value||types.isProxy(value)||Object.getPrototypeOf(value)!==Object.prototype||Reflect.ownKeys(value).join('|')!=='otherArgs')fail('OPTIONS_SHAPE');
      value.retry=null;value.timeout=Math.min(10000,manifest.notAfterMs-now());
      if(!Number.isSafeInteger(value.timeout)||value.timeout<=0)fail('TIMEOUT');return value;
    },
    async _retry(name,tag,operation){
      state();const read=activeReads.get(tag);
      if(this!==db||name!=='batchGetDocuments'||typeof operation!=='function'||types.isProxy(operation)||!read||read.retried)fail('RETRY_SCOPE');
      read.retried=true;
      let called=false,firstError;pending++;
      try{
        const result=await Reflect.apply(original._retry,db,[name,tag,async()=>{
          if(called){blockedRetries++;fail('RETRY_ATTEMPT');}called=true;state();
          try{return await operation();}catch(error){firstError=error;throw error;}
        }]);
        if(!called)fail('MISSING_ATTEMPT');read.provisional=result;
        // The outer requestStream owns this exact return and attaches stream
        // closure observers before its post-await scope check. Do not discard
        // a newly returned live stream merely because authority changed.
        return result;
      }catch(error){unsafe=true;primary??='READ_ATTEMPT';throw firstError??error;}finally{pending--;}
    },
    async requestStream(name,bidirectional,request,tag){
      state();if(this!==db||name!=='batchGetDocuments'||bidirectional!==false||typeof tag!=='string'||!tag||tag.length>128||tags.has(tag))fail('STREAM_SCOPE');
      if(++readCalls>18)fail('READ_CAP');tags.add(tag);const read={retried:false,provisional:null};activeReads.set(tag,read);pending++;
      try{
        const stream=await Reflect.apply(original.requestStream,db,[name,false,request,tag]);
        if(!read.retried||read.provisional!==stream)fail('STREAM_ASSOCIATION');
        const once=field(stream,'once'),remove=field(stream,'removeListener');
        if(typeof once!=='function'||typeof remove!=='function'||types.isProxy(once)||types.isProxy(remove))fail('STREAM_PORTS');
        let settled=false,ended=false;const row={stream};streams.add(row);
        const removeOwn=()=>{for(const [event,fn]of [['end',end],['error',error],['close',close]])Reflect.apply(remove,stream,[event,fn]);};
        function settle(){if(settled)return;settled=true;streams.delete(row);removeOwn();}
        function end(){ended=true;settle();}
        function error(){unsafe=true;primary??='STREAM_ERROR';settle();}
        function close(){if(!ended){unsafe=true;primary??='STREAM_PREMATURE_CLOSE';}settle();}
        for(const [event,fn]of [['end',end],['error',error],['close',close]])Reflect.apply(once,stream,[event,fn]);
        state();return stream;
      }catch(error){unsafe=true;primary??='STREAM_START';throw error;}finally{activeReads.delete(tag);pending--;}
    }
  };
  state();
  return Object.freeze({
    install(){state();if(installed)fail('INSTALL_ORDER');
      try{for(const name of names)Object.defineProperty(db,name,{value:hooks[name],writable:false,configurable:false});installed=true;state();}
      catch(error){unsafe=true;primary??='INSTALL';throw error;}},
    assertCurrent(){if(!installed)fail('NOT_INSTALLED');state();return true;},
    close(){if(closed)return;if(pending||streams.size){failures.push('PENDING_TRANSPORT');fail('CLOSE_PENDING');}
      try{state();}catch{unsafe=true;primary??='CLOSE_POSTFLIGHT';}
      closed=true;if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...failures])});},
    diagnostic:()=>Object.freeze({installed,closed,unsafe,pending,openStreams:streams.size,readCalls,optionCalls,blockedRetries,primary,
      nativeQualified:false,executionReady:false,transportShutdownProven:false,cleanupReady:false})
  });
}
