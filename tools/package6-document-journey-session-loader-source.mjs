// SOURCE ONLY. Extend the existing Firestore collector, never install a second
// SDK loader beside it. No SDK import, native hook, cache mutation or IO on build.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const hash=v=>createHash('sha256').update(v).digest('hex');
const once=(s,a,b)=>{if(s.split(a).length!==2)throw Error('P6_SESSION_LOADER_SHAPE');return s.replace(a,()=>b);};
const basePin='6904902c357d23a65cda33939f22e9173b862d6c30875eac8087ff54e38bd82a';
const support=Object.freeze({
 'package6-document-flow-runtime-firestore-host-source.mjs':'6fdd621c5a08c4097b65e6aced63b45bea0d73822ce99c3224725da7824fcf3e',
 'package6-document-flow-runtime-firestore-factory-source.mjs':'39c550b85a9d293e58af58534f4dc69ced28118950c41285422693a3223a7e85',
 'package6-document-flow-runtime-firestore-entry-source.mjs':'be915fc6a0eb9c9c2f9c6f33584a348636ab41366726e32ea934eca2b430b245',
 'package6-document-flow-runtime-transaction-hook-source.mjs':'7cc278ea9a0034926be7499b42b4eff687299ef3e57f66b33611ac0c927f3057',
 'package6-document-flow-runtime-add-hook-source.mjs':'64cd1106b6b7d49de2c2028f14da5294fc75aa29d7de4eff264c034d3f3a2ceb',
 'package6-document-flow-runtime-update-hook-source.mjs':'54dbf4bb688bb578413e065f34eae124263ed462f3f61deee9ce6d627cd37fbb'
});
const storage='.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/';
const auth='.pnpm/google-auth-library@11.3.0/node_modules/google-auth-library/build/src/auth/';
export const DOCUMENT_SESSION_CLASS_SOURCES=Object.freeze([
 ['File',storage+'file.js',157210,'5afe966ccbb32534b2251d4afb1f698313630ec10f32122c4cef227c1876543b'],
 ['Storage',storage+'storage.js',47308,'d6f84f6f3ee2fd451faa07f4df297c54e1603c89c85440aac240b870de726e45'],
 ['Upload',storage+'resumable-upload.js',51029,'676a6e138307a0e150848f67d4e2102f3ef98c93991e5690a71dd9903d52e60d'],
 ['GoogleAuth',auth+'googleauth.js',37643,'441af154f9fbbdfa47429e5fd3ec535b8cfad837976914a660b9913b579a32bd'],
 ['OAuth2Client',auth+'oauth2client.js',33662,'af1aeb78dcd8ac899f157686f07c7b492131605fbf940909890fe9a4eeb90fe1'],
 ['Gaxios','.pnpm/gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js',22450,'dd3f86c42823271c5424faec676cfd1e29b0bf4d8f56c8dfc002abd6ac7ca89c']
].map(row=>Object.freeze(row)));
export function buildDocumentJourneySessionLoaderSource(){
 const read=(name,pin)=>{const b=fs.readFileSync(new URL(name,import.meta.url));if(hash(b)!==pin)throw Error('P6_SESSION_LOADER_PIN');return b.toString('utf8');};
 let source=read('package6-document-flow-runtime-firestore-loader-source.mjs',basePin).replaceAll('\r\n','\n');
 source=once(source,'export function createDocumentFirestoreLoader(', 'export function createDocumentJourneySessionLoader(');
 source="import {prepareDocumentSessionEsmSourceGuard} from './package6-document-session-esm-source-guard.mjs';\nimport {createDocumentSessionAuthBinding} from './package6-document-session-auth-source.mjs';\nimport {createDocumentSessionClockOwner} from './package6-document-session-clock-source.mjs';\n"+source;
 source=once(source,'  const inside=key=>',`  const sessionRequired=${JSON.stringify(DOCUMENT_SESSION_CLASS_SOURCES)}.map(([name,relative,bytes,pin])=>{
    const row=retained.files.find(item=>item.path===relative);
    if(!row||row.sha256!==pin||row.bytes!==bytes)throw denied();
    const absolute=path.win32.join(ROOT,relative);return {name,absolute,canonical:canonical(absolute)};
  });
  const inside=key=>`);
 source=once(source,'  function poison(code)',`  let sessionModules=null,sessionAttempted=false,sessionSource=null,sessionSourceAttempted=false,sessionAuth=null,authAttempted=false,sessionTransport=null,sessionLease=null,sessionClock=null,clockAttempted=false;
  const sessionClasses=new Map();
  function captureSessionClass(item,value){
    if(sessionClasses.has(item.name)){if(own(value,item.name)!==sessionClasses.get(item.name))fail('SESSION_EXPORT_DRIFT');return;}
    object(value);exportsState.set(value,snapshot(value));
    const ctor=callable(own(value,item.name)),proto=object(own(ctor,'prototype'));
    if(own(proto,'constructor')!==ctor)fail('SESSION_CONSTRUCTOR');
    for(let target of [ctor,proto])for(let n=0;target&&target!==Object.prototype&&target!==Function.prototype;n++){
      if(n>=8)fail('SESSION_PROTOTYPE_DEPTH');object(target);exportsState.set(target,snapshot(target));target=Object.getPrototypeOf(target);
    }
    sessionClasses.set(item.name,ctor);
  }
  function poison(code)`);
 source=once(source,'    observed.set(name,{filename,record:current.record,descriptor:current.descriptor,exports:value});',`    observed.set(name,{filename,record:current.record,descriptor:current.descriptor,exports:value});
    // Firestore may transitively load Auth/Gaxios first. Capture at THAT first
    // completed original load, not later after a caller can change its methods.
    const sessionItem=sessionRequired.find(item=>item.canonical===name);
    if(sessionItem&&loaded===true)captureSessionClass(sessionItem,value);`);
 source=once(source,'  return Object.freeze({load,extensionObservers,','  const api=Object.freeze({load,extensionObservers,');
 source=once(source,'    prepareHost({db,qualificationMaxAttempts}){',`    // One additional collection through the SAME original covered-load guard,
    // cache, resolver and pre-evaluation allocation observers as Firestore.
    collectSession(){
      checked();if(phase!=='COLLECTED'||collecting||depth||sessionAttempted)fail('SESSION_COLLECTION_ORDER');
      sessionAttempted=true;collecting=true;
      try{
        const result={};
        for(const item of sessionRequired){
          const resolved=Reflect.apply(resolver,moduleApi,[item.absolute,null,false]);
          if(canonical(resolved)!==item.canonical||canonical(Reflect.apply(realpath,io,[item.absolute]))!==item.canonical)fail('SESSION_PATH_DRIFT');
          const value=Reflect.apply(load,moduleApi,[item.absolute,null,false]),saved=observed.get(item.canonical);
          if(!saved||saved.exports!==value||own(saved.record,'loaded')!==true)fail('SESSION_UNOBSERVED_EXPORT');
          const ctor=sessionClasses.get(item.name);
          if(!ctor||ctor!==own(value,item.name))fail('SESSION_UNCAPTURED_CLASS');
          result[item.name]=ctor;
        }
        checked();sessionModules=Object.freeze(result);return sessionModules;
      }catch{poison('SESSION_COLLECTION');throw denied();}finally{collecting=false;}
    },
    prepareSessionClock(input){
      checked();if(!sessionModules||sessionSourceAttempted||clockAttempted||depth||collecting)fail('SESSION_CLOCK_ORDER');clockAttempted=true;
      try{sessionClock=createDocumentSessionClockOwner(input);checked();return sessionClock;}
      catch{poison('SESSION_CLOCK');throw denied();}
    },
    prepareSessionSource(){
      checked();if(!sessionModules||collecting||depth||sessionSourceAttempted)fail('SESSION_SOURCE_ORDER');
      sessionSourceAttempted=true;
      try{
        sessionSource=prepareDocumentSessionEsmSourceGuard({retained,loader:api,moduleApi});checked();
        return Object.freeze({...sessionSource,async collectExports(){
          const lease=await sessionSource.collectExports();checked();sessionLease=lease;
          return Object.freeze({...lease,attachTransport(options){checked();if(sessionTransport)fail('SECOND_SESSION_TRANSPORT');
            if(sessionClock){
              const lifecycle=own(options,'lifecycle');for(const key of ['now','schedule','cancel'])if(own(lifecycle,key)!==sessionClock[key])fail('SESSION_CLOCK_SUBSTITUTION');
              sessionClock.now();
            }
            sessionTransport=lease.attachTransport(options);checked();return sessionTransport;}});
        }});
      }
      catch{poison('SESSION_SOURCE');throw denied();}
    },
    prepareSessionAuth(input){
      checked();if(!sessionModules||!sessionSource||authAttempted||depth||collecting)fail('SESSION_AUTH_ORDER');authAttempted=true;
      try{
        object(input);if(Reflect.ownKeys(input).length!==5)fail('SESSION_AUTH_INPUT');
        const options=Object.fromEntries(['plan','authorizationId','transport','now','maxBodyBytes'].map(k=>[k,own(input,k)]));
        if(!sessionTransport||options.transport!==sessionTransport||!sessionSource.diagnostic().collected||!sessionLease)fail('UNOBSERVED_AUTH_TRANSPORT');
        if(sessionClock&&options.now!==sessionClock.now)fail('SESSION_AUTH_CLOCK_SUBSTITUTION');
        const authScope=()=>{checked();if(sessionLease.assertCurrent()!==true)fail('SESSION_AUTH_SOURCE');if(sessionClock)sessionClock.now();return true;};authScope();
        sessionAuth=createDocumentSessionAuthBinding({...options,classes:sessionModules,assertScope:authScope});
        checked();return sessionAuth;
      }catch{poison('SESSION_AUTH');throw denied();}
    },
    prepareHost({db,qualificationMaxAttempts}){`);
 source=once(source,"      if(host&&!host.diagnostic().closed)fail('HOST_NOT_CLOSED');",`      if(host&&!host.diagnostic().closed)fail('HOST_NOT_CLOSED');
      if(sessionAuth&&!sessionAuth.diagnostic().closed)fail('SESSION_AUTH_NOT_CLOSED');
      if(sessionClock){const d=sessionClock.diagnostic();if(!d.closed||d.active)fail('SESSION_CLOCK_NOT_CLOSED');if(d.unsafe){closure.push('SESSION_CLOCK_FAILED');poison('SESSION_CLOCK_CLOSURE');}}
      if(sessionSource){
        const d=sessionSource.diagnostic();
        // Removing CJS containment cannot stand in for ESM/transport shutdown.
        if(!d.closed||d.busy||d.collectorPending||d.hookInstalled)fail('SESSION_SOURCE_NOT_CLOSED');
        if(d.unsafe){closure.push('SESSION_SOURCE_FAILED');poison('SESSION_SOURCE_CLOSURE');}
      }`);
 source=once(source,'      requiredExports:modules?Object.keys(modules).length:0,',`      requiredSessionExports:sessionModules?Object.keys(sessionModules).length:0,sessionSourcePrepared:!!sessionSource,
      sessionExportProvenance:false,sessionInstanceProvenance:false,sessionAuth:sessionAuth?.diagnostic()??null,sessionClock:sessionClock?.diagnostic()??null,
      requiredExports:modules?Object.keys(modules).length:0,`);
 source=once(source,"'COMPATIBLE_ISOLATED_BACKEND_AND_EXACT_EXECUTION_APPROVAL'])})\n  });","'COMPATIBLE_ISOLATED_BACKEND_AND_EXACT_EXECUTION_APPROVAL'])})\n  });\n  return api;");
 const entry='package6-document-journey-session-loader.generated.mjs';
 const files=Object.fromEntries(Object.entries(support).map(([name,pin])=>[name,read(name,pin)]));files[entry]=source;
 const authSource=fs.readFileSync(new URL('./package6-document-session-auth-source.mjs',import.meta.url));
 files['package6-document-session-auth-source.mjs']=authSource.toString('utf8');
 const clockSource=fs.readFileSync(new URL('./package6-document-session-clock-source.mjs',import.meta.url));
 files['package6-document-session-clock-source.mjs']=clockSource.toString('utf8');
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({entry,basePin,supportPins:support,
  classSources:DOCUMENT_SESSION_CLASS_SOURCES,authSourceSha256:hash(authSource),clockSourceSha256:hash(clockSource),sameFirestoreLoader:true,additionalSdkEvaluations:0,
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
  missing:Object.freeze(['NATIVE_FRESH_PROCESS_CACHE_AND_CLASS_ALLOCATION','EXACT_SYNTHETIC_AUTH_CHAIN_AND_REFRESH_CONTAINMENT',
    'NATIVE_CLOCK_AND_PROCESS_ADMISSION','COMPATIBLE_ISOLATED_STORAGE_BACKEND_AND_CURRENT_HOST'])})});
}
