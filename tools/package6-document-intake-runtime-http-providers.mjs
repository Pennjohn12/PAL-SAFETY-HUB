// Inert binding of exact retained native HTTP exports. The actual native load
// is a future approved operation through the EXISTING installed loader only.
import {types} from 'node:util';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/';
export const INTAKE_HTTP_PROVIDER_PINS=Object.freeze([
  ['.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/lib/v2/providers/https.js',7464,'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'],
  ['.pnpm/firebase-functions@7.4.0_firebase-admin@14.5.0/node_modules/firebase-functions/lib/common/providers/https.js',18292,'805c70eeb1d683f2040bc1c270e06449e2ca4105f64fd28439cc2e0467fa57db'],
  ['.pnpm/express@5.2.1/node_modules/express/index.js',224,'4d2f5afc192178c5b0dc418d2da5826d52a8b6998771b011aede7fdba9118140'],
  ['.pnpm/express@5.2.1/node_modules/express/lib/express.js',1636,'4f35e8273a5e78c35e778d14e4a8c80a81ca3e1fc8047dc87d2077b860404572']
].map(Object.freeze));
const denied=()=>Error('P6_INTAKE_HTTP_PROVIDER_DENIED');
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const same=(a,b)=>!!a&&!!b&&Reflect.ownKeys(a).length===Reflect.ownKeys(b).length&&Reflect.ownKeys(a).every(k=>a[k]===b[k]);
const capture=v=>({v:object(v),prototype:Object.getPrototypeOf(v),rows:Reflect.ownKeys(v).map(k=>[k,Object.getOwnPropertyDescriptor(v,k)])});
function check(s){if(Object.getPrototypeOf(s.v)!==s.prototype||Reflect.ownKeys(s.v).length!==s.rows.length||s.rows.some(([k,d])=>!same(Object.getOwnPropertyDescriptor(s.v,k),d)))throw denied();}
export function createDocumentIntakeHttpProviderBinding({moduleApi,loader,serverEntries}){
  object(moduleApi);object(loader);
  if(!Array.isArray(serverEntries)||types.isProxy(serverEntries)||serverEntries.length!==6)throw denied();
  const rows=INTAKE_HTTP_PROVIDER_PINS.map(([path,bytes,sha256])=>{
    const matches=serverEntries.filter(row=>own(row,'path')===ROOT+path);
    if(matches.length!==1||own(matches[0],'bytes')!==bytes||own(matches[0],'sha256')!==sha256)throw denied();return ROOT+path;
  });
  const assertLoader=own(loader,'assertCurrent'),diagnostic=own(loader,'diagnostic');
  if(typeof assertLoader!=='function'||typeof diagnostic!=='function'||types.isProxy(assertLoader)||types.isProxy(diagnostic))throw denied();
  let used=false,unsafe=false,prepared=false,loadDescriptor,ports,snapshots=[];
  const fail=()=>{unsafe=true;throw denied();};
  function state(){try{
    if(unsafe||own(loader,'assertCurrent')!==assertLoader||own(loader,'diagnostic')!==diagnostic||Reflect.apply(assertLoader,loader,[])!==true)fail();
    const d=Reflect.apply(diagnostic,loader,[]);if(d.phase!=='COLLECTED'||d.unsafe||d.pending)fail();
    if(loadDescriptor&&!same(Object.getOwnPropertyDescriptor(moduleApi,'_load'),loadDescriptor))fail();
    snapshots.forEach(check);return true;
  }catch(error){unsafe=true;throw error;}}
  return Object.freeze({
    prepare(){try{
      if(used)fail();used=true;state();loadDescriptor=Object.getOwnPropertyDescriptor(moduleApi,'_load');
      if(!loadDescriptor||!Object.hasOwn(loadDescriptor,'value')||typeof loadDescriptor.value!=='function'||types.isProxy(loadDescriptor.value)||loadDescriptor.writable!==false)fail();
      // Initial state and each preceding post-load check cover this same stack.
      // Preserve every native-load postflight; no verdict survives an await.
      const values=rows.map(name=>{const value=Reflect.apply(loadDescriptor.value,moduleApi,[name,null,false]);state();return object(value);});
      const [https,common,express,implementation]=values;
      const HttpsError=own(https,'HttpsError'),onCall=own(https,'onCall');
      if(HttpsError!==own(common,'HttpsError')||express!==implementation||[HttpsError,onCall,express,own(express,'raw')].some(fn=>typeof fn!=='function'||types.isProxy(fn)))fail();
      // The retained footer exports these selected fields as ordinary data.
      // Unrelated lazy exports are snapshotted by descriptor, never invoked.
      snapshots=[...new Set([...values,HttpsError,own(HttpsError,'prototype'),onCall,own(express,'raw'),
        own(express,'application'),own(express,'request'),own(express,'response')])].map(capture);
      ports=Object.freeze({HttpsError,onCall,express});prepared=true;state();return ports;
    }catch(error){unsafe=true;throw error;}},
    assertCurrent(){if(!prepared)fail();return state();},
    ports(){if(!prepared)fail();state();return ports;},
    diagnostic:()=>Object.freeze({used,prepared,unsafe,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})
  });
}
