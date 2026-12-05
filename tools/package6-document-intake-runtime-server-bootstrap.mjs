// Inactive assembly of the reviewed native source binding, generated factories,
// guarded local transport and complete server session. The future approved
// supervisor supplies verified ports/private IO; there are no live defaults.
import {types} from 'node:util';
import {createDocumentIntakeHttpProviderBinding} from './package6-document-intake-runtime-http-providers.mjs';
import {createDocumentIntakeNativeRuntime} from './package6-document-intake-runtime-native-client.mjs';
import {createDocumentIntakeServerSession} from './package6-document-intake-runtime-server-session.mjs';
const denied=()=>Error('P6_INTAKE_SERVER_BOOTSTRAP_DENIED');
function own(value,key){if(!value||types.isProxy(value))throw denied();const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
export function createDocumentIntakeServerBootstrap(input){
  const names=['network','nativeSource','moduleApi','sourceIo','isBuiltin','credential','startedAtMs','env','journalIo','factories','bundle','now','assertScope'];
  const p=Object.fromEntries(names.map(name=>[name,own(input,name)]));
  const report=Object.hasOwn(input,'report')?own(input,'report'):(()=>{});if(typeof report!=='function'||types.isProxy(report))throw denied();
  const startupOnly=Object.hasOwn(input,'startupOnly')?own(input,'startupOnly'):false;if(typeof startupOnly!=='boolean')throw denied();
  const settleNetwork=Object.hasOwn(input,'settleNetwork')?own(input,'settleNetwork'):null;
  if(Object.hasOwn(input,'settleNetwork')&&(typeof settleNetwork!=='function'||types.isProxy(settleNetwork)))throw denied();
  const network=Object.fromEntries(['assertCurrent','assertComplete','createServer','close','diagnostic'].map(name=>[name,own(p.network,name)]));
  const bind=own(p.nativeSource,'createServerSourceBinding'),manifest=own(p.nativeSource,'manifest');
  if([...Object.values(network),bind,p.isBuiltin,p.now,p.assertScope].some(fn=>typeof fn!=='function'||types.isProxy(fn))||
    own(manifest,'applicationProject')!=='pal-safety-hub-staging'||own(manifest,'clientFunctionsPort')!==8099||own(manifest,'processSplitRequired')!==true||
    !Number.isSafeInteger(p.startedAtMs)||p.startedAtMs<0||p.startedAtMs>8640000000000000-600000)throw denied();
  const call=(name,...args)=>Reflect.apply(network[name],p.network,args);
  let used=false,busy=false,unsafe=false,primary=null,phase='PREPARED',native,session,closing,startStage='SCOPE',startFailure=null;const closure=[];
  const fail=code=>{unsafe=true;primary??=code;throw denied();};
  function scope(){
    const stamp=p.now();if(unsafe||!Number.isSafeInteger(stamp)||stamp<p.startedAtMs||stamp>=p.startedAtMs+240000||p.assertScope()!==true)fail('SCOPE');
    for(const [name,fn]of Object.entries(network))if(own(p.network,name)!==fn)fail('NETWORK_IDENTITY');
    if(own(p.nativeSource,'createServerSourceBinding')!==bind||own(p.nativeSource,'manifest')!==manifest||call('assertCurrent')!==true)fail('SOURCE_IDENTITY');
    return true;
  }
  async function start(){
    let owns=false;
    try{
      scope();if(used||busy)fail('START_ORDER');used=true;busy=true;owns=true;phase='STARTING';
      // Binding construction reads approved source metadata only. The existing
      // loader, never an alternate loader, imports SDKs during native.prepare.
      startStage='SOURCE_BIND';const binding=Reflect.apply(bind,p.nativeSource,[{moduleApi:p.moduleApi,io:p.sourceIo,builtin:p.isBuiltin}]);
      const loader=own(binding,'loader');
      startStage='PROVIDER_BIND';const providers=createDocumentIntakeHttpProviderBinding({moduleApi:p.moduleApi,loader,serverEntries:own(manifest,'serverEntries')});
      startStage='NATIVE_BIND';native=createDocumentIntakeNativeRuntime({loader,providers,credential:p.credential,startedAtMs:p.startedAtMs,env:p.env,
        io:p.journalIo,factories:p.factories,assertScope:scope,now:p.now,report,startupOnly});
      // This is an explicit inert synthetic app identity for the unauthenticated
      // intake fixture, not Admin initialization or real Auth/Storage authority.
      const app=Object.freeze({options:Object.freeze({projectId:'pal-safety-hub-staging',storageBucket:'synthetic-source-bucket'})});
      const hostPorts=Object.freeze({app,readActivationMode:()=>{scope();return 'enabled';},now:p.now,
        expectedBucket:'synthetic-source-bucket',expectedScanBucket:'synthetic-scan-bucket',
        serviceAccount:'synthetic-document@pal-safety-hub-staging.iam.gserviceaccount.com'});
      startStage='SESSION_BIND';session=createDocumentIntakeServerSession({nativeRuntime:native,hostPorts,bundle:p.bundle,createServer:network.createServer,
        startedAtMs:p.startedAtMs,assertScope:scope,now:p.now,startupOnly});
      startStage='SESSION_START';await session.start();scope();phase='RUNNING';
    }catch(error){
      // Fixed stage and closed error-code vocabulary only, never SDK messages,
      // paths, stacks, request bodies or getters/proxy traps.
      let code='UNCLASSIFIED';if(error&&!types.isProxy(error)){const d=Object.getOwnPropertyDescriptor(error,'code');
        if(d&&Object.hasOwn(d,'value')&&['ENOENT','EACCES','EPERM','LOAD_ALIAS_DRIFT','LOAD_CONTENT_DRIFT','LOAD_RESOLUTION','LOAD_UNPINNED_FILE'].includes(d.value))code=d.value;}
      startFailure=Object.freeze({stage:startStage,code});unsafe=true;primary??='START';phase='FAILED';throw denied();
    }finally{if(owns)busy=false;}
  }
  function close(){
    if(closing)return closing;if(busy)fail('CLOSURE_PENDING');
    closing=(async()=>{
      phase='CLOSING';
      try{if(session)await session.close();else if(native)await native.close();}
      catch{unsafe=true;primary??='CLOSURE';closure.push('SERVER_CLOSE');}
      const d=native?.diagnostic();
      // Never restore containment around a still-live or unqualified native
      // client. Its outer supervisor must stop the owned job if closure fails.
      if(d&&(!d.closed||d.used&&!d.terminated)){unsafe=true;closure.push('NATIVE_CLOSURE_UNPROVEN');phase='UNCERTAIN';throw denied();}
      // An owner's bounded event-loop drain may observe natural socket close
      // events only after proven native termination. It cannot replace the
      // complete network assertion or restore containment on failure.
      if(settleNetwork&&d?.used)try{scope();await settleNetwork();scope();}
      catch{unsafe=true;primary??='CLOSURE';closure.push('NETWORK_SETTLEMENT');phase='UNCERTAIN';throw denied();}
      if(used)try{if(call('assertComplete')!==true)throw denied();}catch{unsafe=true;closure.push('NETWORK_INCOMPLETE');}
      try{call('close');}catch{unsafe=true;closure.push('NETWORK_CLOSE');}
      phase=closure.length?'UNCERTAIN':'CLOSED';if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});
    })();return closing;
  }
  return Object.freeze({start,close,
    session(){scope();if(phase!=='RUNNING'||!session)fail('SESSION_ORDER');return session;},
    diagnostic:()=>Object.freeze({phase,used,busy,unsafe,primary,startFailure,closure:Object.freeze([...closure]),native:native?.diagnostic()??null,
      network:call('diagnostic'),executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
