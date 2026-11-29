import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';

const filename = fileURLToPath(new URL('./package8-sdk14-offline-runtime.cjs', import.meta.url));
const root = path.resolve(path.dirname(filename), '..');
const source = fs.readFileSync(filename, 'utf8');
const phases = ['ENTRY','IO_GUARDS','SOURCE_PINS','DEPENDENCY_PINS','FACADE_IMPORT','FACADE_CHECKS','ENDPOINT_IMPORT','CALLABLE_GUARDS',
  'GUARD_1','GUARD_2','GUARD_3','GUARD_4','GUARD_5','GUARD_6','GUARD_7'];
const manifest = JSON.parse(fs.readFileSync(path.join(root,'output/package8-sdk14-disabled-4cc931d/manifest.json'),'utf8'));
const probe = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-current-source-sdk14-probe-8de4d9b/payload/source/functions-employee-link';
const sensitive = 'SENSITIVE_UID person@example.invalid PRIVATE_TOKEN';

async function fixture(fault = '', text = source) {
  const files = new Map();
  const put = (name, bytes) => files.set(path.normalize(name), Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes));
  put(path.join(root,'output/package8-sdk14-disabled-4cc931d/manifest.json'),JSON.stringify(manifest));
  put(path.join(root,'output/package8-sdk14-disabled-4cc931d/source.tgz'),fs.readFileSync(path.join(root,'output/package8-sdk14-disabled-4cc931d/source.tgz')));
  // Read source bytes only, never execute application modules or read actual SDK files.
  for(const entry of manifest.files) put(path.join(root,entry.path),fs.readFileSync(path.join(root,entry.path)));
  for(const name of ['package.json','pnpm-lock.yaml','pnpm-workspace.yaml']) put(path.join(probe,name),files.get(path.join(root,'functions-employee-link',name)));
  put(path.join(probe,'node_modules/firebase-admin/package.json'),JSON.stringify({version:'14.5.0'}));
  put(path.join(probe,'node_modules/firebase-functions/package.json'),JSON.stringify({version:'7.4.0'}));
  const output = [];
  const fakeFs = {
    writeSync(fd, value) { assert.equal(fd,1); output.push(value); return Buffer.byteLength(value); },
    readFileSync(name, encoding) {
      const key = path.normalize(name);
      if(fault === 'source' && key.endsWith('manifest.json')) throw new Error(sensitive);
      if(fault === 'dependency' && key.includes('node_modules')) throw new Error(sensitive);
      assert.ok(files.has(key),'only allowlisted synthetic in-memory files');
      const body = files.get(key);
      return encoding === 'utf8' ? body.toString('utf8') : body;
    }
  };
  const blocked = () => { throw new Error('UNEXPECTED_FIXTURE_NETWORK_OR_PROCESS'); };
  class Socket { connect() { return blocked(); } }
  const net = {Socket,connect:blocked,createConnection:blocked};
  const dns = {lookup:blocked,resolve:blocked,promises:{lookup:blocked,resolve:blocked,resolve4:blocked,resolve6:blocked}};
  const child = Object.fromEntries(['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'].map(key=>[key,blocked]));
  const api = () => ({connect:blocked,request:blocked,get:blocked,createSocket:blocked});
  const fakeModule = {_resolveFilename:request=>request,createRequire:()=>({resolve:request=>`FIXTURE:${request}`})};
  function firestore() {}
  firestore.FieldValue = {serverTimestamp:()=>({fixtureTimestamp:true})};
  firestore.Timestamp = {fromMillis:value=>({toMillis:()=>value})};
  const admin = {apps:[],initializeApp(){},firestore,auth(){},storage(){}};
  if(fault === 'facade-check') admin.firestore.Timestamp = null;
  const endpoints = Object.fromEntries(manifest.callableExports.map((name,index)=>[name,{run(request){
    if(fault === 'guard3' && index === 2) return Promise.resolve('unexpected');
    const error = new Error(request.auth ? 'Employee-link state is not eligible.' : 'fixture unauthenticated');
    error.code = request.auth ? 'failed-precondition' : 'unauthenticated';
    return Promise.reject(error);
  }}]));
  const imports = [];
  const builtins = {'node:fs':fakeFs,'node:assert/strict':assert,'node:path':path,'node:crypto':crypto,'node:module':fakeModule,
    'node:net':net,'node:dns':dns,'node:tls':api(),'node:http':api(),'node:https':api(),'node:http2':api(),'node:dgram':api(),'node:child_process':child};
  const context = {__dirname:path.dirname(filename),process:{version:'v22.23.2',argv:['node',filename],exitCode:0},require(name){
    imports.push(name);
    if(fault === 'bootstrap' && name === 'node:assert/strict') throw new Error(sensitive);
    if(Object.hasOwn(builtins,name)) return builtins[name];
    if(name === '../functions-employee-link/firebase-admin-compat.js') {if(fault === 'facade') throw new Error(sensitive);return admin;}
    if(name === '../functions-employee-link/index.js') {if(fault === 'endpoint') throw new Error(sensitive);return endpoints;}
    throw new Error('UNAPPROVED_FIXTURE_IMPORT');
  }};
  await vm.runInNewContext(text,context,{filename:'synthetic-offline-checker.cjs',timeout:1000});
  return {output:output.join(''),exitCode:context.process.exitCode,imports};
}

test('actual reporting path completes all fixed phases with SDK and IO stubs only', async () => {
  const result = await fixture();
  assert.equal(result.exitCode,0);
  assert.deepEqual(result.output.trim().split('\n'),[...phases.map(name=>`P8_OFFLINE_PHASE=${name}`),'P8_SDK14_OFFLINE_ARCHIVE_FACADE_AND_SEVEN_GUARDS_PASS']);
  assert.ok(result.imports.every(name=>name.startsWith('node:') || name.startsWith('../functions-employee-link/')));
  assert.ok(source.includes('fs.writeSync(1, `P8_OFFLINE_PHASE=${name}'));
});

test('injected stage failures preserve only fixed progress and never sensitive exception text', async () => {
  const cases = [['bootstrap','ENTRY'],['source','SOURCE_PINS'],['dependency','DEPENDENCY_PINS'],['facade','FACADE_IMPORT'],
    ['facade-check','FACADE_CHECKS'],['endpoint','ENDPOINT_IMPORT'],['guard3','GUARD_2']];
  for(const [fault,last] of cases){
    const result = await fixture(fault);
    assert.equal(result.exitCode,1,fault);
    const lines = result.output.trim().split('\n');
    assert.equal(lines.at(-2),`P8_OFFLINE_PHASE=${last}`,fault);
    assert.equal(lines.at(-1),'P8_SDK14_OFFLINE_CHECK_FAIL',fault);
    assert.ok(!result.output.includes(sensitive));
  }
});

test('unknown phase data is rejected rather than echoed', async () => {
  const result = await fixture('',source.replace("phase('SOURCE_PINS')",`phase('${sensitive}')`));
  assert.equal(result.exitCode,1);
  assert.ok(!result.output.includes(sensitive));
  assert.equal(result.output.trim().split('\n').at(-2),'P8_OFFLINE_PHASE=IO_GUARDS');
});
