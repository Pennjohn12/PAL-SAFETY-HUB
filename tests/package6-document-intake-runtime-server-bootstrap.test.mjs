// Existing complete server/native-shaped fixture, actual bootstrap/provider/
// generated network/runtime code. Source binding, SDK exports and IO are fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareDocumentIntakeServerNetworkSource} from '../tools/package6-document-intake-runtime-network-source.mjs';
const file=new URL('./package6-document-intake-runtime-server-session.test.mjs',import.meta.url),raw=fs.readFileSync(file,'utf8');
assert.equal(createHash('sha256').update(raw).digest('hex'),'69e37d1f3804db985a079266eb602eb5a24c96d6166ff3e65a5e2dd7245183ff');
let prefix=raw.split('\ntest(')[0].replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(file.href));
const marker='const httpFile=',at=prefix.indexOf(marker);assert.ok(at>0);
prefix=prefix.slice(0,at)+`
source=once(source,'  const controller=createDocumentIntakeRuntimeController({', '  let nativeInput;const controller=createDocumentIntakeRuntimeController((nativeInput={');
source=once(source,'return witness;}}});', 'return witness;}}}));');
source=once(source,'  return {controller,contract,Timestamp,', '  return {controller,contract,Timestamp,nativeInput,');
`+prefix.slice(at);
const cut=prefix.indexOf('const {setup:prepare}=await import(url(composite));');assert.ok(cut>0);prefix=prefix.slice(0,cut);
const guard=prepareDocumentIntakeServerNetworkSource({startedAtMs:1800000000000});
const fixtureFile=new URL('./package6-document-intake-runtime-network-source.test.mjs',import.meta.url),fixtureRaw=fs.readFileSync(fixtureFile,'utf8');
assert.equal(createHash('sha256').update(fixtureRaw).digest('hex'),'1d2aad892eeb2e9fe742d129047df7703c15de799916ce017553c99b5965e4b4');
const fake=fixtureRaw.slice(fixtureRaw.indexOf('function fixture(){'),fixtureRaw.indexOf('\ntest(')).replace('function fixture(){','function networkFixture(Listener){')
  .replace('class Server extends EventEmitter{listen(){listens++;return this;}}','const Server=Listener;');
const header=`import {types} from 'node:util';
import {createDocumentIntakeServerBootstrap} from '${new URL('../tools/package6-document-intake-runtime-server-bootstrap.mjs',import.meta.url).href}';
import {INTAKE_HTTP_PROVIDER_PINS} from '${new URL('../tools/package6-document-intake-runtime-http-providers.mjs',import.meta.url).href}';
`;
const install="\nconst install=new Function('types',"+JSON.stringify(guard.source.replace("import {types} from 'node:util';",'').replace('export function installDocumentIntakeServerNetworkGuard','function installDocumentIntakeServerNetworkGuard')+'\nreturn installDocumentIntakeServerNetworkGuard;')+")(types);\n"+fake;
const assembly=`
  const network=networkFixture(Listener),input=x.nativeInput,moduleApi={};
  Object.assign(express,{application:{},request:{},response:{}});
  const https={HttpsError:x.f.options.HttpsError,onCall},load=name=>name.endsWith('/https.js')?https:express;
  const priorInstall=input.loader.install,priorClose=input.loader.close;
  input.loader.install=()=>{priorInstall();Object.defineProperty(moduleApi,'_load',{value:load,writable:false,configurable:true});};
  input.loader.close=()=>{priorClose();delete moduleApi._load;};
  const serverEntries=INTAKE_HTTP_PROVIDER_PINS.map(([path,bytes,sha256])=>({path:'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/'+path,bytes,sha256}));
  serverEntries.push({path:'synthetic-package-a.json'},{path:'synthetic-package-b.json'});
  const nativeSource={manifest:{applicationProject:'pal-safety-hub-staging',clientFunctionsPort:8099,processSplitRequired:true,serverEntries},
    createServerSourceBinding({moduleApi:actual}){assert.equal(actual,moduleApi);return{loader:input.loader};}};
  const bootstrap=createDocumentIntakeServerBootstrap({network:network.guard,nativeSource,moduleApi,sourceIo:{},isBuiltin:()=>true,
    credential:input.credential,startedAtMs,env:input.env,journalIo:input.io,factories:input.factories,bundle:buildDocumentInitiationSource(),
    now:Date.now,assertScope:()=>allowed});
  const server=Object.freeze({start:bootstrap.start,close:bootstrap.close,diagnostic:bootstrap.diagnostic,
    takeServerReceipt:id=>bootstrap.session().takeServerReceipt(id),validate:()=>bootstrap.session().validate()});
`;
const tail=`
composite=${JSON.stringify(header)}+composite+${JSON.stringify(install)};
composite=once(composite,'const express=()=>({disable(){},set(){},use:fn=>middleware.push(fn)});', 'const express=()=>Object.assign(()=>{},{disable(){},set(){},use:fn=>middleware.push(fn)});');
composite=once(composite,"close(cb){events.push('http-close');cb();}","close(cb){events.push('http-close');this.emit('close');cb();}");
const serverAt=composite.indexOf('  const server=createDocumentIntakeRuntimeHttp('),startAt=composite.indexOf('  await server.start();',serverAt);
assert.ok(serverAt>0&&startAt>serverAt);composite=composite.slice(0,serverAt)+${JSON.stringify(assembly)}+composite.slice(startAt);
composite=once(composite,'return{x,contract,server,events,apps,calls:', 'return{x,contract,server,events,apps,network,bootstrap,calls:');
const {setup:prepare}=await import(url(composite));export {prepare};`;
const {prepare}=await import('data:text/javascript;base64,'+Buffer.from(prefix+tail).toString('base64'));

test('one bootstrap joins actual provider binding native runtime guarded HTTP and complete fixture before reverse closure',async()=>{
  const s=await prepare();const result=await s.run();assert.equal(result.matched,8);await s.server.validate();await s.server.close();
  const d=s.bootstrap.diagnostic();assert.equal(d.phase,'CLOSED');assert.equal(d.native.closed,true);assert.equal(d.native.terminated,true);
  assert.equal(d.network.listenerClosed,true);assert.equal(d.network.restored,true);assert.equal(s.x.descriptorCloses(),1);
  assert.deepEqual(s.x.nativeCounts(),{constructions:1,terminations:1});assert.equal(d.executionReady,false);assert.equal(d.processShutdownProven,false);
});
test('unproved native termination preserves network containment for the outer owner instead of fabricating safe closure',async()=>{
  const s=await prepare({terminateError:true});await s.run();await s.server.validate();await assert.rejects(s.server.close());
  const d=s.bootstrap.diagnostic();assert.equal(d.phase,'UNCERTAIN');assert.equal(d.native.terminated,false);
  assert.equal(d.network.restorationAttempted,false);assert.equal(d.network.restored,false);
  assert.ok(d.closure.includes('NATIVE_CLOSURE_UNPROVEN'));assert.equal(d.processShutdownProven,false);
});
