// Inert journal adapter for the exact current intake fixture. A future host
// supplies the separately derived writer only after qualifying native IO/root.
import {types} from 'node:util';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
const denied=()=>Error('P6_INTAKE_JOURNAL_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
export function createDocumentIntakeRuntimeJournal({startedAtMs,writer,startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  const manifest=createDocumentServerClientIntakeFixture({startedAtMs}).manifest;
  const ports=Object.fromEntries(['create','append','close'].map(k=>{const fn=own(writer,k);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return[k,(...a)=>Reflect.apply(fn,writer,a)];}));
  let pending=null,completed=0,unsafe=false,closed=false,busy=false,primary=null,closure=[];
  const fail=phase=>{unsafe=true;primary??=phase;throw denied();};
  const safe=()=>{if(unsafe||closed||busy)fail('TERMINAL');};
  const digest=v=>{if(typeof v!=='string'||!/^[a-f0-9]{64}$/.test(v))fail('DIGEST');return v;};
  function persist(row,create=false){
    busy=true;try{if(ports[create?'create':'append'](JSON.stringify(row)+'\n')!==true||unsafe)fail('PERSIST');}
    catch{fail('PERSIST');}finally{busy=false;}
  }
  function close(){
    if(closed)return;if(busy)fail('CLOSE_PENDING');closed=true;
    if(pending){unsafe=true;primary??='UNCONFIRMED_COMMIT';}
    try{ports.close();}catch{unsafe=true;closure.push('WRITER_CLOSE');}
    if(unsafe)throw denied();
  }
  try{persist({version:1,scope:'P6_DOCUMENT_INTAKE_PLANNED_ONLY',startedAtMs,bundleSha256:manifest.bundleSha256,
    paths:manifest.seedPaths,applicationWritePath:startupOnly?null:manifest.applicationWritePath,plannedWrites:startupOnly?3:4},true);}
  catch{try{close();}catch{}throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});}
  return Object.freeze({
    before(input){
      try{
      safe();if(pending||completed>=(startupOnly?1:2)||!input||types.isProxy(input)||Object.getPrototypeOf(input)!==Object.prototype
        ||Reflect.ownKeys(input).length!==3)fail('BEFORE_ORDER');
      const paths=own(input,'paths'),expected=completed===0?manifest.seedPaths:[manifest.applicationWritePath];
      if(own(input,'kind')!=='JOURNEY_WRITE'||types.isProxy(paths)||!Array.isArray(paths)||Object.getPrototypeOf(paths)!==Array.prototype
        ||paths.length!==expected.length||Reflect.ownKeys(paths).length!==paths.length+1)fail('PATHS');
      for(let i=0;i<expected.length;i++)if(own(paths,String(i))!==expected[i])fail('PATHS');
      const requestSha256=digest(own(input,'requestSha256')),token=Object.freeze({});
      pending={token,requestSha256};
      persist({version:1,kind:'PLANNED_INTAKE_COMMIT',sequence:completed+1,paths:[...expected],requestSha256});
      return token;
      }catch{fail('BEFORE_SCHEMA');}
    },
    after(token,responseSha256){
      safe();if(!pending||pending.token!==token)fail('RESPONSE_ASSOCIATION');digest(responseSha256);
      persist({version:1,kind:'OBSERVED_INTAKE_COMMIT',sequence:completed+1,requestSha256:pending.requestSha256,responseSha256});
      pending=null;completed++;
    },close,
    diagnostic:()=>Object.freeze({completed,pending:!!pending,unsafe,closed,busy,primary,closure:Object.freeze([...closure]),
      executionReady:false,nativeQualified:false,durabilityQualified:false,ownershipCredit:false,cleanupReady:false})
  });
}
