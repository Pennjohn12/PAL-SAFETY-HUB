// INACTIVE adapter SOURCE. No imports, entry point, actual server or timer.
// Only fake injected ports may evaluate this factory under local preparation.
export function createNodeLoopbackAdapter({createServer,onFailure}){
  if(typeof createServer!=='function'||typeof onFailure!=='function')throw Error('LOOPBACK_ADAPTER_DENIED');
  let constructions=0,requestCount=0,servedCount=0,unexpectedRequestCount=0;
  const construct=function(options,handle){
    if(++constructions!==1){unexpectedRequestCount++;try{onFailure('LOOPBACK_ADAPTER_DENIED');}catch{}throw Error('LOOPBACK_ADAPTER_DENIED');}
    let retired=false,requestSeen=false;const sockets=new Set();
    const fail=()=>{if(retired)return;retired=true;unexpectedRequestCount++;for(const s of sockets){try{s.destroy();}catch{}}
      try{onFailure('LOOPBACK_ADAPTER_DENIED');}catch{}};
    const server=createServer({...options,insecureHTTPParser:false,joinDuplicateHeaders:false},(req,res)=>{
      requestCount++;if(retired||requestSeen){try{req.destroy();}catch{}fail();return;}requestSeen=true;
      let ended=false,bad=false,snapshot;
      const deny=()=>{bad=true;fail();try{req.destroy();}catch{}};
      try{
        // Copy at arrival; never retain a mutable rawHeaders reference or body.
        if(!Array.isArray(req.rawHeaders)||req.rawHeaders.length>128)throw Error();
        snapshot={method:req.method,url:req.url,httpVersion:req.httpVersion,rawHeaders:[...req.rawHeaders],complete:false,bodyChunks:[]};
        req.on('data',deny);req.on('aborted',deny);req.on('error',deny);
        req.on('close',()=>{if(!ended)deny();});
        res.on('error',deny);res.on('close',()=>{if(!res.writableFinished)deny();});
        req.on('end',()=>{
          if(ended||bad||retired)return;ended=true;
          try{snapshot.complete=req.complete===true;let status=0,completed=false;
            handle(snapshot,{writeHead(code,headers){status=code;if(code!==200)fail();return res.writeHead(code,headers);},
              end(body,callback){return res.end(body,()=>{if(completed)return;completed=true;
                if(status===200&&!retired)servedCount++;if(typeof callback==='function')callback();});}});
          }catch{deny();}
        });
        req.resume();
      }catch{deny();}
    });
    try{
      server.maxHeadersCount=64;server.maxRequestsPerSocket=1;
      server.requestTimeout=5000;server.headersTimeout=5000;server.keepAliveTimeout=1;
      server.setTimeout(5000,()=>fail());
      server.on('connection',socket=>{
        if(retired||sockets.size!==0){try{socket.destroy();}catch{}fail();return;}
        sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',fail);
        socket.setTimeout(5000,fail);
      });
      for(const event of ['upgrade','connect','checkContinue','checkExpectation','clientError','dropRequest'])server.on(event,fail);
      if(retired){try{server.closeAllConnections();}catch{}throw Error();}
      return server;
    }catch{fail();throw Error('LOOPBACK_ADAPTER_DENIED');}
  };
  construct.snapshot=()=>Object.freeze({requestCount,servedCount,unexpectedRequestCount});
  return construct;
}
