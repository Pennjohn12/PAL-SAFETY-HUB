import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {runPairedLifecycle,allowedConnect} from '../tools/package6-client-server-rules-local-host-source-r06.mjs';
function model(failure){const calls=[],ports={};for(const name of ['verify','startFirestore','readyFirestore','createStorage','startStorage','readyStorage','matrix','postMatrix','closeStorage','closeFirestore','proveStopped'])ports[name]=async()=>{calls.push(name);if(name===failure)throw Error(name);return name==='matrix'?0:{};};return {ports,calls};}
test('post-matrix listener recheck occurs before either engine stops',async()=>{
  const {ports,calls}=model();await runPairedLifecycle(ports);
  assert.deepEqual(calls.slice(-5),['matrix','postMatrix','closeStorage','closeFirestore','proveStopped']);
});
test('failed recheck preserves failure and still closes owned engines',async()=>{
  const {ports,calls}=model('postMatrix');await assert.rejects(runPairedLifecycle(ports),/postMatrix/);
  assert.deepEqual(calls.slice(-3),['closeStorage','closeFirestore','proveStopped']);
});
test('failed matrix cannot claim a listener recheck',async()=>{
  const {ports,calls}=model('matrix');await assert.rejects(runPairedLifecycle(ports),/matrix/);assert.equal(calls.includes('postMatrix'),false);
});
test('dynamic internal port is not admitted by Node transport policy',()=>{
  assert.equal(allowedConnect({host:'127.0.0.1',port:55001}),false);
  for(const port of [8097,8098,9151,9201])assert.equal(allowedConnect({host:'127.0.0.1',port}),true);
  const host=fs.readFileSync(new URL('../tools/package6-client-server-rules-local-host-r06.mjs',import.meta.url),'utf8');
  assert.match(host,/deadline\(permission,15000,'LISTENER_RECHECK_TIMEOUT'\)/);
  assert.match(host,/RECHECK \$\{planHash\}/);
});
