// Whole owned server lifecycle source. Native ports remain supplied only by a
// future approved fresh host; this module imports no SDK and starts nothing.
import {createDocumentIntakeRuntimeHttp} from './package6-document-intake-runtime-http.mjs';
const denied=()=>Error('P6_INTAKE_SERVER_SESSION_DENIED');
export function createDocumentIntakeServerSession({nativeRuntime,hostPorts,bundle,createServer,startedAtMs,assertScope,now,startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  let used=false,busy=false,unsafe=false,http,phase='PREPARED',primary=null,closing;
  const fail=code=>{unsafe=true;primary??=code;throw denied();};
  function scope(){const stamp=now();if(unsafe||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=startedAtMs+240000||assertScope()!==true)fail('SCOPE');return true;}
  async function start(){let owns=false;try{
    scope();if(used||busy)fail('START_ORDER');used=true;busy=true;owns=true;phase='STARTING';
    await nativeRuntime.prepare();scope();const ports=nativeRuntime.applicationPorts();
    if(typeof ports.onCall!=='function'||typeof ports.express!=='function')fail('HTTP_EXPORTS');
    http=createDocumentIntakeRuntimeHttp({startedAtMs,runtime:nativeRuntime,bundle,hostPorts:{...hostPorts,
      HttpsError:ports.HttpsError,FieldValue:ports.FieldValue,Timestamp:ports.Timestamp,onCall:ports.onCall},
      express:ports.express,createServer,assertScope:scope,now,startupOnly});
    await http.start();scope();phase='RUNNING';
  }catch(error){unsafe=true;primary??='START';phase='FAILED';throw error;}finally{if(owns)busy=false;}}
  async function validate(){let owns=false;try{
    scope();if(phase!=='RUNNING'||busy)fail('VALIDATE_ORDER');busy=true;owns=true;
    const result=await http.validate();scope();phase='VALIDATED';return result;
  }catch(error){unsafe=true;primary??='VALIDATE';phase='FAILED';throw error;}finally{if(owns)busy=false;}}
  function close(){
    if(closing)return closing;if(busy)fail('CLOSE_PENDING');
    closing=(async()=>{
      phase='CLOSING';try{if(http)await http.close();else await nativeRuntime.close();}
      catch{unsafe=true;primary??='CLOSURE';phase='UNCERTAIN';throw denied();}
      phase='CLOSED';if(unsafe)throw denied();
    })();return closing;
  }
  return Object.freeze({start,validate,close,
    async takeServerReceipt(id){try{scope();if(phase!=='RUNNING'||!http)fail('RECEIPT_PHASE');return await http.takeServerReceipt(id);}catch(error){unsafe=true;primary??='RECEIPT';throw error;}},
    diagnostic:()=>Object.freeze({phase,used,busy,unsafe,primary,native:nativeRuntime.diagnostic(),http:http?.diagnostic()??null,
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
