// Inert preparation. SDK ports are supplied only by a separately qualified host.
// No SDK import, custom callable protocol, retry, Auth or Storage API here.
import {DOCUMENT_CALLABLE_BRIDGE_SCOPE as C} from './package6-document-server-client-callable-bridge.mjs';
const APP='p6-document-server-client-r01';
const EXPIRED='This PAL link expired. Ask PAL Office for a new link.';
const deny=()=>{throw Error('P6_DOCUMENT_CALLABLE_CLIENT_DENIED');};
export async function runDocumentServerClientCallableClient({sdk,contract,takeServerReceipt,assertScope,now=Date.now}){
  const names=['getApps','initializeApp','deleteApp','getFunctions','connectFunctionsEmulator','httpsCallable'];
  if(!sdk||names.some(name=>typeof sdk[name]!=='function')||typeof takeServerReceipt!=='function'||typeof assertScope!=='function'||typeof now!=='function')deny();
  if(!contract||typeof contract.assertOutcome!=='function'||!Array.isArray(contract.cases)||contract.cases.length<1||contract.cases.length>C.maxCases||
    contract.manifest?.project!==C.project||contract.manifest.bundleSha256!==C.bundleSha256||contract.manifest.caseCount!==contract.cases.length)deny();
  const cases=contract.cases.map(row=>({id:row.id,route:row.route,data:structuredClone(row.data)}));
  if(new Set(cases.map(row=>row.id)).size!==cases.length||cases.some(row=>typeof row.id!=='string'||!C.routes.includes(row.route)||
    row.route==='updatePublicIntakeV2'&&row.data?.action!=='basic'))deny();
  let app,functions,primary=null,disposeError=null,disposed=false,attempted=0,matched=0;
  const check=()=>{
    const stamp=now();if(!Number.isSafeInteger(stamp)||stamp<contract.manifest.startedAtMs||stamp>contract.manifest.notAfterMs)deny();
    // Must reject unqualified SDK origin, other component registration, missing
    // network guard, stale approval, or non-isolated backend. Not an attestation
    // fabricated here; injected tests deliberately receive no native credit.
    if(assertScope({app,functions,project:C.project,host:C.host,port:C.port})!==true)deny();
  };
  try{
    check();if(sdk.getApps().some(value=>value.name===APP))deny();
    app=sdk.initializeApp({projectId:C.project,apiKey:'synthetic-no-auth-key'},APP);
    if(!app||app.name!==APP||app.options?.projectId!==C.project||!sdk.getApps().includes(app))deny();
    functions=sdk.getFunctions(app,'us-central1');
    if(functions.app!==app)deny();
    sdk.connectFunctionsEmulator(functions,C.host,C.port);check();
    for(const item of cases){
      check();const callable=sdk.httpsCallable(functions,item.route,{timeout:45000});
      if(typeof callable!=='function')deny();
      let reply,error;attempted++;
      try{reply=await callable(item.data);}catch(value){error=value;}
      // Never catch fixture assertions as if they were a native SDK denial.
      if(error&&(!['functions/permission-denied','functions/deadline-exceeded'].includes(error.code)||
        error.code==='functions/deadline-exceeded'&&error.message!==EXPIRED))throw error;
      try{
        check();const receipt=await takeServerReceipt(item.id);
        const expectedStatus=error?(error.code==='functions/permission-denied'?403:504):200;
        if(receipt?.caseId!==item.id||receipt.route!==item.route||receipt.statusCode!==expectedStatus||
          !Number.isSafeInteger(receipt.responseBytes)||receipt.responseBytes<1||receipt.responseBytes>C.responseBytes)deny();
        if(!error&&(!reply||!Object.hasOwn(reply,'data')))deny();
        contract.assertOutcome(item.id,error?{code:error.code}:{data:reply.data});matched++;
      }catch(validation){
        if(error)throw new AggregateError([error,validation],'P6_DOCUMENT_CALLABLE_CLIENT_UNCONFIRMED_DENIAL',{cause:error});
        throw validation;
      }
    }
    check();
  }catch(error){primary=error;}
  finally{
    if(app){try{await sdk.deleteApp(app);if(sdk.getApps().includes(app))deny();disposed=true;}catch(error){disposeError=error;}}
  }
  if(primary&&disposeError)throw new AggregateError([primary,disposeError],'P6_DOCUMENT_CALLABLE_CLIENT_AND_DISPOSAL_FAILED',{cause:primary});
  if(primary)throw primary;if(disposeError)throw disposeError;
  return Object.freeze({attempted,matched,appDisposed:disposed,nativeQualified:false,executionReady:false,
    transportShutdownProven:false,cleanupReady:false,
    missing:Object.freeze(['NATIVE_MODULE_AND_RESPONSE_PROVENANCE','SOCKET_DRAIN_AND_OWNED_PROCESS_SHUTDOWN',
      'NATIVE_WRITE_WITNESS_AND_FINAL_SNAPSHOTS','FRESH_EXACT_EXECUTION_APPROVAL'])});
}
