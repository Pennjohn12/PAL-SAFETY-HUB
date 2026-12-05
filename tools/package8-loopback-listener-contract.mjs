// Offline transport/lifetime contract. All server, timer, claim and evidence
// ports MUST be injected. No Node HTTP import, CLI, bind or timer at import time.
import {createLoopbackServingModel,LOOPBACK_DOM_ADDRESS} from './package8-loopback-dom-source.mjs';
const fail=()=>{throw Error('LOOPBACK_REQUEST_DENIED');};
function own(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return[k,d.value];}));
}
function headerValues(value){
  if(!Array.isArray(value)||value.length>128||value.length%2||Reflect.ownKeys(value).length!==value.length+1)return fail();
  const result=[];
  for(let i=0;i<value.length;i++){const d=Object.getOwnPropertyDescriptor(value,String(i));
    if(!d?.enumerable||!Object.hasOwn(d,'value')||typeof d.value!=='string')return fail();result.push(d.value);}
  return result;
}
export function normalizeLoopbackRequest(value){
  try{
    const v=own(value,['method','url','httpVersion','rawHeaders','complete','bodyChunks']);
    if(v.httpVersion!=='1.1'||v.complete!==true||typeof v.method!=='string'||typeof v.url!=='string'||v.url.length>512||
      !Array.isArray(v.bodyChunks)||v.bodyChunks.length!==0||Reflect.ownKeys(v.bodyChunks).length!==1)return fail();
    const raw=headerValues(v.rawHeaders),headers=new Map();let bytes=0;
    for(let i=0;i<raw.length;i+=2){const name=raw[i].toLowerCase(),val=raw[i+1];bytes+=raw[i].length+val.length+4;
      if(bytes>8192||! /^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)||/[^\x20-\x7e]/.test(val)||headers.has(name))return fail();
      headers.set(name,val);}
    if(!headers.has('host')||headers.has('transfer-encoding')||headers.has('upgrade')||
      /(?:^|,)\s*upgrade\s*(?:,|$)/i.test(headers.get('connection')||'')||
      (headers.has('content-length')&&headers.get('content-length')!=='0'))return fail();
    return Object.freeze({method:v.method,path:v.url,host:headers.get('host'),range:headers.get('range')||'',
      cookie:headers.get('cookie')||'',authorization:headers.get('authorization')||'',origin:headers.get('origin')||'',bodyBytes:Buffer.alloc(0)});
  }catch{return fail();}
}

export function createLoopbackListenerContract(options){
  const v=own(options,['artifact','expectedSha256','now','createServer','setDeadline','clearDeadline','claimAttempt','record']);
  for(const k of ['now','createServer','setDeadline','clearDeadline','claimAttempt','record'])if(typeof v[k]!=='function')return fail();
  const model=createLoopbackServingModel({artifact:v.artifact,expectedSha256:v.expectedSha256,now:v.now});
  let state='READY',server=null,timer=null,claimed=false,served=false,stopping=false,closing=false,failed=false,verified=false;
  function record(label){try{v.record(label);return true;}catch{failed=true;return false;}}
  function stop(label,isFailure=false){
    if(isFailure)failed=true;
    if(!stopping){
      stopping=true;state='STOPPING';model.close();
      if(timer!==null){const t=timer;timer=null;try{v.clearDeadline(t);}catch{failed=true;}}
      record(label);
    }
    if(!server){verified=true;state=failed?'FAILED':'CLOSED';return;}
    if(closing)return;closing=true;verified=false;state='STOPPING';
    try{server.closeAllConnections();}catch{failed=true;}
    try{
      server.close(error=>{
        if(error)failed=true;
        try{verified=server.address()===null;}catch{verified=false;}
        if(!verified)failed=true;record(verified?'MODEL_SHUTDOWN_VERIFIED':'MODEL_SHUTDOWN_UNVERIFIED');
        state=failed?'FAILED':'CLOSED';
      });
    }catch{failed=true;verified=false;state='FAILED';}
  }
  function handle(raw,response){
    if(state!=='LISTENING'){try{response.writeHead(410);response.end('');}catch{}return;}
    let result;
    try{result=model.handle(normalizeLoopbackRequest(raw));}catch{result={status:400,headers:{'cache-control':'no-store'},body:''};}
    try{
      response.writeHead(result.status,result.headers);
      if(result.status===200)served=true;
      response.end(result.body,()=>{if(result.status===200)stop('MODEL_RESPONSE_ENDED');});
    }catch{stop('MODEL_RESPONSE_FAILED',true);}
  }
  return Object.freeze({
    // Invoked with FAKE ports in offline tests only. A real adapter/runner and
    // separately approved one-run boundary are still required before execution.
    startForModel(){
      if(state!=='READY')return false;state='STARTING';
      try{
        if(v.claimAttempt()!==true){stop('MODEL_CLAIM_DENIED',true);return false;}claimed=true;
        if(!model.claimForModel()||!record('MODEL_CLAIMED')){stop('MODEL_START_DENIED',true);return false;}
        if(stopping)return false;
        const t=v.setDeadline(()=>stop('MODEL_DEADLINE',true),LOOPBACK_DOM_ADDRESS.maxLifetimeMs);
        if(stopping){try{v.clearDeadline(t);}catch{failed=true;}return false;}timer=t;
        if(t===null||t===undefined){stop('MODEL_TIMER_DENIED',true);return false;}
        server=v.createServer({maxHeaderSize:8192,requestTimeout:5000,headersTimeout:5000,keepAliveTimeout:1},handle);
        if(!server||['on','listen','address','closeAllConnections','close'].some(k=>typeof server[k]!=='function'))throw Error();
        if(stopping){stop('MODEL_LATE_SERVER',true);return false;}
        server.on('error',()=>stop('MODEL_LISTENER_ERROR',true));
        server.on('clientError',()=>stop('MODEL_CLIENT_ERROR',true));
        server.listen({host:LOOPBACK_DOM_ADDRESS.host,port:LOOPBACK_DOM_ADDRESS.port,exclusive:true},()=>{
          if(stopping)return;
          try{const a=server.address();if(!a||a.address!==LOOPBACK_DOM_ADDRESS.host||a.port!==LOOPBACK_DOM_ADDRESS.port||a.family!=='IPv4')throw Error();
            state='LISTENING';if(!record('MODEL_LISTENING'))stop('MODEL_EVIDENCE_FAILED',true);
          }catch{stop('MODEL_BINDING_DENIED',true);}
        });
        return !stopping;
      }catch{stop('MODEL_START_FAILED',true);return false;}
    },
    abort(){stop('MODEL_ABORTED',true);},
    snapshot:()=>Object.freeze({state,claimed,served,shutdownVerified:verified})
  });
}
