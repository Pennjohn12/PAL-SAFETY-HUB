// Inactive fixed synthetic fixture driver. No SDK/app/process creation or port
// invocation on import. Real invocation requires a separately approved host.
import {createUploadFlowRuntimeProviderBinding} from './package6-upload-flow-runtime-provider-binding.mjs';
import {observeUploadFlowFixtureHostRoute} from './package6-upload-flow-runtime-entry.mjs';
import {loadUploadFlowFixtureSource} from '../tests/helpers/package6-upload-flow-fixture.mjs';
const denied=()=>Error('P6_UPLOAD_FIXTURE_SCOPE_DENIED');
export function createUploadFlowFixtureDriver({assembly,FirestoreType,Timestamp,FieldValue,HttpsError,app,provider,FileType,StorageType,methods}){
  const plan=assembly.plan;let binding,runtime,cleanupOptions=null,scanBody=null,closed=false,unsafe=false,busy=false,started=false,stage='CONSTRUCT',primaryPhase=null;
  const closureFailures=[];
  function note(code){unsafe=true;if(!closureFailures.includes(code))closureFailures.push(code);}
  function current(){
    if(closed||unsafe||assembly.diagnostic().closed||assembly.diagnostic().unsafe)throw denied();
    // The private entry context binds this observation to the SAME db/env.
    // It remains a tuple check, not independent socket/environment attestation.
    observeUploadFlowFixtureHostRoute(assembly,FirestoreType);
    if(binding?.diagnostic().unsafe)throw denied();
  }
  function close(){
    closed=true;
    try{if(binding){const before=binding.diagnostic();binding.close();const after=binding.diagnostic();if(after.pending||after.openStreams||(!before.unsafe&&after.unsafe))note('STORAGE_CLOSE_UNCERTAIN');}}catch{note('STORAGE_CLOSE');}
    try{assembly.close();}catch{note('ASSEMBLY_CLOSE');}
    if(busy)note('BUSY_CLOSE');if(closureFailures.length)throw Error('P6_UPLOAD_FIXTURE_CLOSE_FAILED');
  }
  try{
    current();
    binding=createUploadFlowRuntimeProviderBinding({assembly,app,provider,FileType,StorageType,methods});
    assembly.bindResourceHealthCheck(()=>binding.assertHealthy());current();
    runtime=loadUploadFlowFixtureSource().createUploadScanQueueCandidate({app,getFirestore:()=>{current();return assembly.capture;},
      getStorage:requested=>{current();return binding.getStorage(requested);},FieldValue,HttpsError,readActivationMode:()=>{current();return 'enabled';},
      expectedBucket:plan.objects[0].bucket,expectedScanBucket:plan.objects[1].bucket});current();stage='READY';
  }catch{primaryPhase='CONSTRUCT';try{close();}catch{}throw Error('P6_UPLOAD_FIXTURE_PRIMARY_CONSTRUCT');}
  async function action(phase,operation,{terminal=false}={}){
    current();if(busy){unsafe=true;throw denied();}busy=true;stage=phase;
    try{
      const result=await operation();
      if(!terminal)current();else if(unsafe||!assembly.diagnostic().cleanupComplete)throw denied();
      stage=phase+'_DONE';return result;
    }catch{unsafe=true;primaryPhase??=phase;throw Error('P6_UPLOAD_FIXTURE_PRIMARY_'+phase);}
    finally{busy=false;}
  }
  async function preparedCleanupOptions(){
    if(!cleanupOptions){const result=await binding.prepareCleanupOptions();current();cleanupOptions=result;}
    return cleanupOptions;
  }
  return Object.freeze({plan,
    seedAndCreate:()=>action('SEED_CREATE',async()=>{
      if(started)throw denied();started=true;await assembly.seed();current();await binding.createSource();current();
      return Object.freeze({status:'created',nativeQualified:false});
    }),
    finalize:()=>action('FINALIZE',async()=>{
      if(!started)throw denied();const result=await runtime.createFinalizer().finalize({data:{...plan.request}});current();
      if(result.status!=='quarantined')throw denied();return Object.freeze({status:'quarantined',nativeQualified:false});
    }),
    recordCleanScan:()=>action('SCAN',async()=>{
      if(!started)throw denied();const snapshot=await assembly.capture.doc(plan.fixedPaths[1]).get();current();if(!snapshot.exists)throw denied();const grant=snapshot.data();
      const scanner=runtime.createScannerProcessor({requireScannerContext:()=>{current();return 'synthetic-scanner@example.invalid';},
        readScannerPrincipal:()=>{current();return 'synthetic-scanner@example.invalid';},now:()=>Date.now(),Timestamp});
      if(!scanBody)scanBody=Object.freeze({result:'clean',authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',
        scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,sha256:plan.expectedBytes.sha256,
        clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:Object.freeze(grant.objectIdentity)});
      const result=await scanner.record('synthetic',scanBody);current();
      if(!['clean','duplicate'].includes(result.status))throw denied();return Object.freeze({status:result.status,nativeQualified:false});
    }),
    preview:()=>action('PREVIEW',async()=>{
      const options=await preparedCleanupOptions();current();const result=await assembly.prepareCleanupPreview({...options,receipt:assembly.witnessedCopyReceipt()});current();
      return Object.freeze({contentAndVersionsMatch:result.contentAndVersionsMatch,executionReady:false,nativeQualified:false});
    }),
    cleanup:()=>action('CLEANUP',async()=>{
      const options=await preparedCleanupOptions();current();const result=await assembly.cleanupFixture(options);
      // No further backend action after terminal fixture cleanup. Closing the
      // provider facade is local resource observation, NOT transport proof.
      try{binding.close();const after=binding.diagnostic();if(after.unsafe||after.pending||after.openStreams){note('STORAGE_CLOSE_UNCERTAIN');throw denied();}}catch{note('STORAGE_CLOSE');throw denied();}closed=true;return result;
    },{terminal:true}),
    close,
    diagnostic(){return Object.freeze({closed,unsafe,busy,stage,primaryPhase,closureFailures:Object.freeze([...closureFailures]),
      assembly:assembly.diagnostic(),storage:binding?.diagnostic()??null,
      nativeQualified:false,transportVerified:false,executionReady:false,scannerRuntimeQualified:false});}
  });
}
