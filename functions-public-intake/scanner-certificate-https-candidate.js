'use strict';
// INACTIVE native-port implementation. Host supplies reviewed node:https
// request and timer functions; no imports, sockets or timers at construction.
const URL='https://www.googleapis.com/oauth2/v1/certs';
function createScannerCertificateHttpsCandidate(options){
  const fail=()=>Error('P6_SCANNER_CERTIFICATES_UNAVAILABLE');
  const keys=['httpsRequest','setTimer','clearTimer'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw fail();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value')||typeof d.value!=='function')throw fail();p[key]=d.value;}
  return Object.freeze({requestCertificates(input){
    const expected={url:URL,method:'GET',timeoutMs:5000,maxBytes:65536,redirects:0,retries:0};
    if(!input||Object.getPrototypeOf(input)!==Object.prototype||Reflect.ownKeys(input).length!==6)return Promise.reject(fail());
    for(const [key,value]of Object.entries(expected)){const d=Object.getOwnPropertyDescriptor(input,key);if(!d||!Object.hasOwn(d,'value')||d.value!==value)return Promise.reject(fail());}
    return new Promise((resolve,reject)=>{
      let request,response,timer,timerCreated=false,done=false,responseSeen=false,total=0;
      const chunks=[];
      const destroy=value=>{try{value?.destroy();}catch{/* Fixed rejection only; no raw error. */}};
      function finish(error,bytes){
        if(done)return;done=true;chunks.length=0;
        try{if(timerCreated)p.clearTimer(timer);}catch{error=true;}
        if(error){destroy(response);destroy(request);reject(fail());}else resolve(bytes);
      }
      try{
        // Absolute deadline, not merely an idle socket timeout. No timeout retry.
        timer=p.setTimer(()=>finish(true),5000);timerCreated=true;
        if(done){try{p.clearTimer(timer);}catch{}return;}
        const made=p.httpsRequest(URL,{method:'GET',agent:false,rejectUnauthorized:true,maxHeaderSize:16384,
          headers:{accept:'application/json'}},incoming=>{
          if(done){destroy(incoming);return;}
          if(responseSeen){destroy(incoming);finish(true);return;}
          responseSeen=true;response=incoming;
          try{
            if(incoming.statusCode!==200||typeof incoming.on!=='function'){finish(true);return;}
            incoming.on('error',()=>finish(true));incoming.on('aborted',()=>finish(true));
            incoming.on('close',()=>{if(!done)finish(true);});
            incoming.on('data',chunk=>{
              if(done)return;
              if(!Buffer.isBuffer(chunk)||chunk.length>65536-total){finish(true);return;}
              total+=chunk.length;chunks.push(chunk);
            });
            incoming.on('end',()=>{
              if(done)return;
              if(incoming.complete!==true||total<2){finish(true);return;}
              finish(false,Buffer.concat(chunks,total));
            });
          }catch{finish(true);}
        });
        request=made;
        if(done){destroy(request);return;}
        if(!request||typeof request.on!=='function'||typeof request.end!=='function'||typeof request.destroy!=='function'){finish(true);return;}
        request.on('error',()=>finish(true));request.end();
      }catch{finish(true);}
    });
  }});
}
module.exports={createScannerCertificateHttpsCandidate};
// Exact Node request/TLS/DNS/timer behavior and native closure are unqualified.
// No authorization header, token, credential, redirect, retry or proxy port.
