// Inactive assembly of existing owned runtime and callable/HTTP ports. Native
// imports, listeners, backend and process ownership require separate admission.
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
import {createDocumentServerClientCallableBridge} from './package6-document-server-client-callable-bridge.mjs';
import {createDocumentServerClientHttpHost} from './package6-document-server-client-http-host.mjs';
const denied=()=>Error('P6_INTAKE_RUNTIME_HTTP_DENIED');
export function createDocumentIntakeRuntimeHttp({startedAtMs,runtime,bundle,hostPorts,express,createServer,assertScope,now,startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  if(typeof assertScope!=='function'||typeof now!=='function')throw denied();
  const contract=createDocumentServerClientIntakeFixture({startedAtMs});
  let phase='PREPARED',unsafe=false,busy=false,receiptPending=false,next=0,bridge,http,closing,primary=null;
  const closure=[];
  function fail(code){unsafe=true;primary??=code;throw denied();}
  function window(){
    const time=now();if(unsafe||!Number.isSafeInteger(time)||time<startedAtMs||time>=contract.manifest.notAfterMs
      ||assertScope()!==true)fail('SCOPE');return true;
  }
  function scope(){window();if(runtime.assertReady()!==true)fail('RUNTIME_SCOPE');return true;}
  async function start(){
    let owns=false;
    try{
      if(phase!=='PREPARED'||busy)fail('START_ORDER');scope();busy=true;owns=true;phase='STARTING';
      bridge=createDocumentServerClientCallableBridge({bundle,cases:contract.cases,startupOnly,
        hostPorts:{...hostPorts,getFirestore(app){if(app!==hostPorts.app)fail('APP_IDENTITY');window();return runtime.database();}}});
      http=createDocumentServerClientHttpHost({express,createServer,bridge,cases:contract.cases,assertScope:scope});
      await http.start();scope();phase='RUNNING';
    }catch(error){unsafe=true;primary??='START';phase='FAILED';throw error;}finally{if(owns)busy=false;}
  }
  async function takeServerReceipt(caseId){
    let owns=false;
    try{
      if(startupOnly||phase!=='RUNNING'||receiptPending||next>=contract.cases.length||caseId!==contract.cases[next].id)fail('RECEIPT_ORDER');
      scope();receiptPending=true;owns=true;
      const receipt=await http.takeServerReceipt(caseId);scope();
      const status=next===6?504:[3,4,7].includes(next)?403:200;
      if(receipt.caseId!==caseId||receipt.route!==contract.cases[next].route||receipt.nativeQualified!==false||receipt.statusCode!==status)fail('RECEIPT_ASSOCIATION');
      next++;return receipt;
    }catch(error){unsafe=true;primary??='RECEIPT';throw error;}finally{if(owns)receiptPending=false;}
  }
  async function validate(){
    let owns=false;
    try{
      if(startupOnly||phase!=='RUNNING'||busy||receiptPending||next!==8)fail('VALIDATE_ORDER');scope();busy=true;owns=true;
      const h=http.diagnostic(),b=bridge.diagnostic();
      if(h.unsafe||h.active||h.pendingReceipts||h.completedReceipts!==8||b.unsafe||b.active||b.completed!==8||b.providerAttempts)fail('HTTP_COUNTS');
      const result=await runtime.validate();
      window();
      phase='VALIDATED';return Object.freeze({serverReceipts:8,database:result,nativeQualified:false,executionReady:false,cleanupReady:false});
    }catch(error){unsafe=true;primary??='VALIDATION';phase='FAILED';throw error;}finally{if(owns)busy=false;}
  }
  function close(){
    if(closing)return closing;
    if(busy||receiptPending)fail('CLOSE_PENDING');
    closing=(async()=>{
      phase='CLOSING';
      if(http)try{await http.stop();}catch{unsafe=true;closure.push('HTTP_STOP');}
      // Socket close is not cancellation of a still-running handler. Retain the
      // database/journal until that work settles; never fabricate safe closure.
      if(http?.diagnostic().active||bridge?.diagnostic().active){phase='UNCLOSED';fail('HANDLER_PENDING');}
      if(bridge)try{bridge.close();}catch{unsafe=true;closure.push('BRIDGE_CLOSE');}
      try{await runtime.close();}catch{unsafe=true;closure.push('RUNTIME_CLOSE');}
      phase='CLOSED';if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});
    })();return closing;
  }
  return Object.freeze({start,takeServerReceipt,validate,close,
    diagnostic:()=>Object.freeze({phase,unsafe,busy,receiptPending,pairedReceipts:next,primary,closure:Object.freeze([...closure]),
      nativeQualified:false,executionReady:false,processShutdownProven:false,cleanupReady:false})});
}
