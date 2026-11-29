// Compose the concrete prepared runtime and transport guard. No native imports,
// construction, listener, data/file IO or process operation happens on import.
import {createDocumentIntakeRuntimeController} from './package6-document-intake-runtime-controller.mjs';
import {createDocumentIntakeTransportGuard} from './package6-document-intake-runtime-transport.mjs';
const denied=()=>Error('P6_INTAKE_OWNED_RUNTIME_DENIED');
export function createDocumentIntakeOwnedRuntime(input){
  const {db,startedAtMs,assertScope,now}=input;
  const transport=createDocumentIntakeTransportGuard({db,startedAtMs,assertScope,now});
  let unsafe=false,primary=null;
  const runtime=createDocumentIntakeRuntimeController({...input,assertScope(){
    // The transport's current check synchronously invokes this same assertScope.
    // Retain it once, not twice; transport identity and time checks still run.
    if(unsafe||transport.assertCurrent()!==true)throw denied();return true;
  }});
  const fail=phase=>{unsafe=true;primary??=phase;throw denied();};
  return Object.freeze({
    async prepare(){try{transport.install();return await runtime.prepare();}catch(error){unsafe=true;primary??='PREPARE';throw error;}},
    // Controller healthy() synchronously invokes transport.assertCurrent(); no await or cached verdict.
    database(){if(unsafe)fail('DATABASE');return runtime.database();},
    assertReady(){if(unsafe)fail('READY');return runtime.assertReady();},
    async validate(){
      try{
        // Controller checks the full chain synchronously before its first await.
        if(unsafe)fail('VALIDATE');const result=await runtime.validate();transport.assertCurrent();
        const t=transport.diagnostic();
        if(t.pending||t.openStreams||t.readCalls!==18||t.optionCalls!==22||t.blockedRetries)fail('TRANSPORT_COUNTS');
        return Object.freeze({...result,observedReadStreams:18,observedCallOptions:22,transportShutdownProven:false});
      }catch(error){unsafe=true;primary??='VALIDATION';throw error;}
    },
    close(){
      const closure=[];
      try{runtime.close();}catch{closure.push('RUNTIME');}
      try{transport.close();}catch{closure.push('TRANSPORT');}
      if(closure.length||unsafe){unsafe=true;throw Object.assign(denied(),{primary,closure:Object.freeze(closure)});}
    },
    diagnostic:()=>Object.freeze({...runtime.diagnostic(),unsafe:unsafe||runtime.diagnostic().unsafe||transport.diagnostic().unsafe,
      primary:primary??runtime.diagnostic().primary,transport:transport.diagnostic(),processShutdownProven:false})
  });
}
