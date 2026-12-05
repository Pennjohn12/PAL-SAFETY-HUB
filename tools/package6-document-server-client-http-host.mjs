// Inactive composition. Supplied Express/HTTP factories are never loaded here.
// A later specifically approved supervisor owns provenance, process isolation,
// native database/write witnesses and real socket/process shutdown evidence.
import {DOCUMENT_CALLABLE_BRIDGE_SCOPE as C} from './package6-document-server-client-callable-bridge.mjs';
const denied=()=>Error('P6_DOCUMENT_CLIENT_HTTP_HOST_DENIED');
export function createDocumentServerClientHttpHost({express,createServer,bridge,cases,assertScope}){
  if(typeof express!=='function'||typeof express.raw!=='function'||typeof createServer!=='function'
    ||typeof assertScope!=='function'||typeof bridge?.dispatch!=='function'||typeof bridge?.diagnostic!=='function'
    ||!Array.isArray(cases)||cases.length<1||cases.length>C.maxCases)throw denied();
  const ids=cases.map(row=>row.id);if(ids.some(id=>typeof id!=='string')||new Set(ids).size!==ids.length)throw denied();
  let state='PREPARED',unsafe=false,listener=null,app=null,started=false,stopPromise=null,active=0,consumed=0;
  const sockets=new Set(),receipts=new Map(),waiting=new Map();
  function scope(){if(assertScope()!==true)throw denied();}
  function poison(){unsafe=true;for(const row of waiting.values())row.reject(denied());waiting.clear();}
  function fail(){poison();throw denied();}
  function refuse(req,res){poison();req.destroy();res.destroy();}
  async function dispatch(req,res){
    if(unsafe||state!=='LISTENING'){refuse(req,res);return;}
    active++;
    try{
      scope();if(!Buffer.isBuffer(req.body)||req.body.length>C.requestBytes)throw denied();
      req.rawBody=req.body;req.body=JSON.parse(req.rawBody.toString('utf8'));
      const receipt=await bridge.dispatch(req,res);scope();
      if(receipt.caseId!==ids[consumed]||receipts.has(receipt.caseId)||unsafe)throw denied();
      consumed++;receipts.set(receipt.caseId,receipt);
      const waiter=waiting.get(receipt.caseId);if(waiter){waiting.delete(receipt.caseId);waiter.resolve(receipt);}
    }catch{refuse(req,res);}finally{active--;}
  }
  async function start(){
    if(started||state!=='PREPARED'||unsafe)fail();started=true;state='STARTING';
    try{
      scope();app=express();app.disable('x-powered-by');app.set('trust proxy',false);
      // raw-body enforces the cap before JSON parsing or native callable entry.
      app.use(express.raw({type:'application/json',limit:C.requestBytes,inflate:false}));
      app.use((req,res)=>{void dispatch(req,res);});
      app.use((error,req,res,next)=>{refuse(req,res);});
      listener=createServer(app);listener.requestTimeout=C.requestMs;listener.headersTimeout=C.requestMs;
      listener.keepAliveTimeout=1000;listener.maxHeadersCount=16;listener.maxRequestsPerSocket=C.maxCases;
      listener.on('connection',socket=>{
        if(unsafe||!['STARTING','LISTENING'].includes(state)||sockets.size>=2){poison();socket.destroy();return;}
        sockets.add(socket);socket.once('close',()=>sockets.delete(socket));
        socket.on('error',()=>poison());
      });
      listener.on('clientError',(error,socket)=>{poison();socket.destroy();});
      listener.on('error',()=>poison());
      let startTimer;
      try{await new Promise((resolve,reject)=>{
        const onError=()=>{listener.removeListener('listening',onListening);reject(denied());};
        const onListening=()=>{listener.removeListener('error',onError);resolve();};
        listener.once('error',onError);listener.once('listening',onListening);
        startTimer=setTimeout(()=>{listener.removeListener('error',onError);listener.removeListener('listening',onListening);poison();reject(denied());},C.requestMs);
        listener.listen({host:C.host,port:C.port,exclusive:true});
      });}finally{clearTimeout(startTimer);}
      const address=listener.address();if(!address||address.address!==C.host||address.port!==C.port||address.family!=='IPv4')fail();
      scope();if(unsafe)fail();state='LISTENING';
    }catch(error){poison();state='FAILED';throw error;}
  }
  async function takeServerReceipt(caseId){
    if(unsafe||state!=='LISTENING'||!ids.includes(caseId)||waiting.has(caseId))fail();
    const value=receipts.get(caseId);
    if(value===null)fail();
    if(value){receipts.set(caseId,null);return value;}
    if(caseId!==ids[consumed])fail();
    let timer;
    try{
      const result=await new Promise((resolve,reject)=>{
        waiting.set(caseId,{resolve,reject});timer=setTimeout(()=>{poison();reject(denied());},C.requestMs);
      });
      if(unsafe)fail();receipts.set(caseId,null);return result;
    }finally{clearTimeout(timer);waiting.delete(caseId);}
  }
  function stop(){
    if(stopPromise)return stopPromise;
    stopPromise=(async()=>{
      if(state==='PREPARED'){state='CLOSED';return;}
      state='STOPPING';for(const row of waiting.values())row.reject(denied());waiting.clear();
      if(listener){
        let timer;
        try{
          await new Promise((resolve,reject)=>{
            timer=setTimeout(()=>{poison();reject(denied());},C.requestMs);
            // Request handlers are not cancelled by destroying sockets. Pending
            // bridge work below still prevents a successful closure receipt.
            listener.close(error=>{if(error&&error.code!=='ERR_SERVER_NOT_RUNNING')reject(denied());else resolve();});
            listener.closeIdleConnections();listener.closeAllConnections();
            for(const socket of sockets)socket.destroy();
          });
        }catch{poison();}finally{clearTimeout(timer);}
      }
      if(active||sockets.size||bridge.diagnostic().active){poison();state='UNCLOSED';throw denied();}
      state='CLOSED';if(unsafe)throw denied();
    })();return stopPromise;
  }
  return Object.freeze({start,stop,takeServerReceipt,
    diagnostic:()=>Object.freeze({state,unsafe,started,active,sockets:sockets.size,completedReceipts:consumed,
      pendingReceipts:waiting.size,nativeQualified:false,executionReady:false,processShutdownProven:false})});
}
