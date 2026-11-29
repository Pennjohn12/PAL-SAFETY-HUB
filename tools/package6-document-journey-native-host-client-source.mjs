// Source-only adaptation of retained native client lifecycle to the concrete
// actor + canonical owner. Never loads an SDK, creates a client or writes files.
import fs from 'node:fs';import {createHash} from 'node:crypto';import vm from 'node:vm';
const PIN='909938a3acc867c61efa5bdeed1f8d934e03d5a758b5cecfbe9432a1d37805bd';
const sha=value=>createHash('sha256').update(value).digest('hex');
const fail=()=>{throw Error('P6_JOURNEY_NATIVE_CLIENT_SOURCE_DENIED');};
function once(source,a,b){if(source.split(a).length!==2)fail();return source.replace(a,()=>b);}
export function buildDocumentJourneyNativeClientSource(read=()=>fs.readFileSync(new URL('./package6-document-intake-runtime-native-client.mjs',import.meta.url))){
 const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==9409||sha(bytes)!==PIN)fail();
 let source=bytes.toString('utf8').replace(/\r\n/g,'\n');
 source=once(source,"import {createDocumentIntakeOwnedRuntime} from './package6-document-intake-runtime-owned.mjs';",
  "import {createHash} from 'node:crypto';\nimport {createDocumentJourneyOwnedRuntime} from './package6-document-journey-native-owned.mjs';");
 source=once(source,'createDocumentIntakeNativeRuntime({loader,providers,credential,startedAtMs,env,io,factories,assertScope,now,report=()=>{},startupOnly=false})',
  'createDocumentJourneyNativeRuntime({loader,providers,credential,startedAtMs,env,plan,seedIo,journeyIo,actorIo,routeDependencies,officeUid,adminUid,employeeUid,capabilityToken,factories,assertScope,now,report=()=>{},startupOnly=false})');
 source=once(source,"  if(typeof startupOnly!=='boolean')throw denied();",
  "  if(startupOnly!==false||!routeDependencies||types.isProxy(routeDependencies)||Object.getPrototypeOf(routeDependencies)!==Object.prototype||!Object.isExtensible(routeDependencies)||typeof capabilityToken!=='string'||!/^synthetic-[A-Za-z0-9_-]{8,100}$/.test(capabilityToken))throw denied();");
 const old='      runtime=createDocumentIntakeOwnedRuntime({startedAtMs,db,modules,HttpsError,env,io,factories,assertScope:scope,now,report,startupOnly});';
 const replacement=`      // Bind the ACTUAL model host options carrier before the backend guard is
      // constructed. The same immutable carrier is returned to route assembly.
      const Timestamp=own(own(modules,'timestamp.js'),'Timestamp'),FieldValue=own(own(modules,'field-value.js'),'FieldValue');
      const fromMillis=own(Timestamp,'fromMillis');if(typeof fromMillis!=='function'||types.isProxy(fromMillis))fail('TIMESTAMP_EXPORT');
      for(const key of ['getFirestore','Timestamp','FieldValue','HttpsError']){
        const d=Object.getOwnPropertyDescriptor(routeDependencies,key);if(d&&(!Object.hasOwn(d,'value')||d.configurable!==true))fail('HOST_CARRIER');
      }
      const getFirestore=function(app){scope();if(app!==undefined&&app!==own(routeDependencies,'app'))fail('APP_IDENTITY');return db;};
      for(const [key,value]of Object.entries({getFirestore,Timestamp,FieldValue,HttpsError}))Object.defineProperty(routeDependencies,key,{value,writable:false,configurable:false,enumerable:true});
      Object.freeze(routeDependencies);
      const seedData=Object.freeze({name:'Synthetic',payrollIdUploadCount:0,w4Completed:false,publicAccess:Object.freeze({
        tokenHash:createHash('sha256').update(capabilityToken).digest('hex'),expiresAt:Reflect.apply(fromMillis,Timestamp,[startedAtMs+180000])})});
      runtime=createDocumentJourneyOwnedRuntime({plan,startedAtMs,db,modules,env,seedData,seedIo,journeyIo,actorIo,routeDependencies,
        officeUid,adminUid,employeeUid,factories,assertScope:scope,now});`;
 source=once(source,old,replacement);
 source=once(source,'Object.freeze({seeded:3,nativeQualified:false,executionReady:false})','Object.freeze({seeded:4,actorProfiles:3,intakeSeeds:1,nativeQualified:false,executionReady:false})');
 source=once(source,"assertScope()!==true)fail('SCOPE');","assertScope()!==true||unsafe||closed)fail('SCOPE');");
 source=once(source,"      if(installed)try{call('assertCurrent');}","      // Never restore native loader containment around an unterminated client.\n      if(db&&!terminated)throw Object.assign(denied(),{primary,jobStopRequired:true,closure:Object.freeze([...closure])});\n      if(installed)try{call('assertCurrent');}");
 source=once(source,'    database(){if(!runtime)fail(\'NOT_PREPARED\');return runtime.database();}',
  "    hostDependencies(){if(!runtime||runtime.assertReady()!==true)fail('NOT_PREPARED');return routeDependencies;},\n    database(){if(!runtime)fail('NOT_PREPARED');return runtime.database();}");
 new vm.Script(source.replace(/^import .*;\n/gm,'').replace(/^export /gm,''));
 return Object.freeze({source,manifest:Object.freeze({sourceSha256:sha(source),sourceBytes:Buffer.byteLength(source),inputSha256:PIN,
  exportName:'createDocumentJourneyNativeRuntime',scope:'DIRECT_NATIVE_FIRESTORE_ONLY_AUTH_STORAGE_SCANNER_MODELED',
  actorProfileCreates:3,intakeSeedWrites:1,canonicalApplicationWrites:31,actorPhaseReadStreams:6,finalActorReadStreams:3,
  nativeLoaderLifecycleRetained:true,nativeTerminationLifecycleRetained:true,failedTerminationRetainsLoader:true,httpClientAcceptance:false,
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false,
  missing:Object.freeze(['QUALIFIED_DIRECT_HOST_AND_EXACT_PLAN_EXECUTION','NATIVE_IO_AND_PRIVATE_ROOT_ASSOCIATION','FRESH_KERNEL_OWNED_FIRESTORE_BACKEND','EXACT_ONE_RUN_APPROVAL','ACTUAL_AUTH_STORAGE_SCANNER_AND_BROWSER_ACCEPTANCE'])})});
}
