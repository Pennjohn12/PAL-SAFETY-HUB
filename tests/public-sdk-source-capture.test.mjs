// Mock filesystem/HTTPS only; default network transport is NEVER invoked.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {EventEmitter} from 'node:events';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {capturePublicSdkSources,inspectPublicSdkSource,publicSdkRequest,PUBLIC_SDK_URLS,PUBLIC_SDK_ROOT} from '../tools/package8-public-sdk-source-capture.mjs';
const bytes=Buffer.from('import {x} from "https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js"; export const synthetic = 1;\n');
function fixture(){
  const files=new Map(),calls=[];let exists=false,started=false,kind='directory',redirect=false;
  const io={realpathSync:p=>redirect?p+'-other':p,existsSync:()=>exists,mkdirSync:()=>{exists=true;},
    lstatSync:()=>({isSymbolicLink:()=>kind==='symlink',isDirectory:()=>kind==='directory'}),
    writeFileSync:(p,b,options)=>{assert.equal(options.flag,'wx');assert.ok(p.startsWith(PUBLIC_SDK_ROOT+path.sep));
      assert.equal(files.has(p),false);files.set(p,Buffer.from(b));if(path.basename(p)==='STARTED')started=true;},
    readFileSync:p=>files.get(p)};
  const request=async url=>{assert.equal(started,true);calls.push(url);return bytes;};
  return {io,request,calls,files,exists:()=>{exists=true;},kind:v=>{kind=v;},redirect:()=>{redirect=true;}};
}
function transport({status=200,type='application/javascript',chunks=[bytes],length=bytes.length}={}){
  const calls=[];let destroyed=0;
  return {calls,destroyed:()=>destroyed,get(url,options,next){
    calls.push({url,options});const request=new EventEmitter();request.destroy=()=>{destroyed++;};
    queueMicrotask(()=>{const response=new EventEmitter();response.destroy=()=>{destroyed++;};response.statusCode=status;
      response.headers={'content-type':type,...(length===undefined?{}:{'content-length':length})};
      next(response);if(!destroyed){for(const b of chunks)response.emit('data',b);response.emit('end');}
    });return request;
  }};
}

test('literal approval and closed environment precede every filesystem or request operation',async()=>{
  const forbidden=new Proxy({},{get(){assert.fail('Filesystem touched before guard');}});
  for(const options of [{approved:false,env:{}},{approved:true,env:{NODE_OPTIONS:'x'}},{approved:true,env:{HTTPS_PROXY:'x'}},
    {approved:true,env:{GOOGLE_APPLICATION_CREDENTIALS:'x'}},{approved:true,env:{NODE_USE_ENV_PROXY:'1'}}]){
    await assert.rejects(()=>capturePublicSdkSources({...options,io:forbidden,request:()=>assert.fail('network')}),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
  }
});

test('five literal public files are captured once with exclusive writes and bounded source-only manifest, never executed',async()=>{
  const f=fixture(),manifest=await capturePublicSdkSources({approved:true,env:{},io:f.io,request:f.request});
  assert.deepEqual(f.calls,PUBLIC_SDK_URLS);assert.equal(manifest.requests,5);assert.equal(manifest.files.length,5);
  assert.equal(manifest.status,'PUBLIC_SDK_SOURCE_ONLY_NOT_AUDIT_OR_RUNTIME');assert.equal(f.files.size,7);
  for(const entry of manifest.files){assert.match(entry.sha256,/^[0-9a-f]{64}$/);assert.equal(entry.bytes,bytes.length);assert.deepEqual(entry.staticImports,[PUBLIC_SDK_URLS[0]]);}
  await assert.rejects(()=>capturePublicSdkSources({approved:true,env:{},io:f.io,request:f.request}),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
  assert.equal(f.calls.length,5);
});

test('existing root, redirected parent or link root refuse without fetching or cleanup; partial attempt is retained',async()=>{
  for(const change of [f=>f.exists(),f=>f.redirect(),f=>f.kind('symlink')]){
    const f=fixture();change(f);await assert.rejects(()=>capturePublicSdkSources({approved:true,env:{},io:f.io,request:f.request}),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
    assert.equal(f.calls.length,0);
  }
  const f=fixture();let n=0;
  await assert.rejects(()=>capturePublicSdkSources({approved:true,env:{},io:f.io,request:async url=>{
    f.calls.push(url);if(++n===2)throw Error('PRIVATE synthetic failure');return bytes;}}));
  assert.equal(f.calls.length,2);assert.equal(f.files.size,2);assert.ok(f.files.has(path.join(PUBLIC_SDK_ROOT,'STARTED')));
  assert.equal(f.files.has(path.join(PUBLIC_SDK_ROOT,'manifest.json')),false);
});

test('TLS request is URL-allowlisted and credential-free with no redirects, compression or proxy transport',async()=>{
  const wire=transport();assert.deepEqual(await publicSdkRequest(PUBLIC_SDK_URLS[0],wire),bytes);
  assert.equal(wire.calls.length,1);assert.deepEqual(wire.calls[0],{url:PUBLIC_SDK_URLS[0],options:{agent:false,rejectUnauthorized:true,
    headers:{Accept:'application/javascript, text/javascript','Accept-Encoding':'identity'}}});
  for(const url of ['http://www.gstatic.com/firebasejs/10.12.0/firebase-app.js',PUBLIC_SDK_URLS[0]+'?token=x',
    'https://example.invalid/firebase-app.js','https://www.gstatic.com/firebasejs/11.10.0/firebase-app.js']){
    await assert.rejects(()=>publicSdkRequest(url,wire),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
  }assert.equal(wire.calls.length,1);
});

test('redirects, wrong MIME, length mismatch, over-cap stream and invalid UTF8 deny without retry',async()=>{
  for(const settings of [{status:302},{type:'text/html'},{length:bytes.length+1},{length:4194305},
    {length:undefined,chunks:[Buffer.alloc(4194305)]}]){
    const wire=transport(settings);await assert.rejects(()=>publicSdkRequest(PUBLIC_SDK_URLS[0],wire),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
    assert.equal(wire.calls.length,1);
  }
  for(const value of [Buffer.from('short'),Buffer.alloc(4194305),Buffer.from([...Buffer.alloc(40,65),0xff]),Buffer.alloc(40)]){
    assert.throws(()=>inspectPublicSdkSource(value),/PUBLIC_SDK_SOURCE_CAPTURE_FAILED/);
  }
});

test('actual unapproved CLI refusal preserves absent or consumed root and prints fixed failure only; timeout and source-only surface remain literal',()=>{
  const existed=fs.existsSync(PUBLIC_SDK_ROOT);
  let result;
  try{execFileSync(process.execPath,['tools/package8-public-sdk-source-capture.mjs','--not-approved'],{timeout:5000,stdio:['pipe','pipe','pipe']});assert.fail('must refuse');}
  catch(error){result=error;}
  assert.equal(result.status,1);assert.equal(String(result.stdout).trim(),'P8_PUBLIC_SDK_SOURCE_CAPTURE_FAIL|NO_RETRY|EVIDENCE_PRESERVED');
  assert.equal(String(result.stderr),'');assert.equal(fs.existsSync(PUBLIC_SDK_ROOT),existed);
  const source=fs.readFileSync(new URL('../tools/package8-public-sdk-source-capture.mjs',import.meta.url),'utf8');
  assert.match(source,/TIMEOUT=15000/);assert.match(source,/process\.exit\(ok\?0:1\)/);
  assert.match(source,/process\.exit\(1\);\},90000\)/);
  assert.doesNotMatch(source,/\b(?:eval|initializeApp|initializeTestEnvironment|spawn|execFile|unlinkSync|rmSync)\s*\(|await import\(/);
});

test('consumed r01 public-source receipt pins every saved artifact and module syntax without evaluating or importing SDK code',()=>{
  const hash=b=>createHash('sha256').update(b).digest('hex');
  const manifestBytes=fs.readFileSync(path.join(PUBLIC_SDK_ROOT,'manifest.json'));
  assert.equal(hash(manifestBytes),'8201df9efb7239ec06a043f886f82b905ad14525657db57ff4e361115bcb7590');
  const m=JSON.parse(manifestBytes);assert.equal(m.status,'PUBLIC_SDK_SOURCE_ONLY_NOT_AUDIT_OR_RUNTIME');
  assert.equal(m.requests,5);assert.equal(m.version,'10.12.0');assert.deepEqual(m.files.map(f=>f.url),PUBLIC_SDK_URLS);
  assert.deepEqual(fs.readdirSync(PUBLIC_SDK_ROOT).sort(),['STARTED','manifest.json',...m.files.map(f=>f.file)].sort());
  assert.equal(fs.readFileSync(path.join(PUBLIC_SDK_ROOT,'STARTED'),'utf8'),'SOURCE_ONLY_ONE_ATTEMPT_NO_RETRY\n');
  for(const file of m.files){
    const target=path.join(PUBLIC_SDK_ROOT,file.file);assert.equal(fs.lstatSync(target).isSymbolicLink(),false);
    assert.equal(fs.realpathSync(target),target);const source=fs.readFileSync(target);
    assert.equal(source.length,file.bytes);assert.equal(hash(source),file.sha256);
    assert.deepEqual(inspectPublicSdkSource(source).staticImports,file.staticImports);assert.equal(file.dynamicImportObserved,false);
    assert.ok(file.staticImports.every(url=>url===PUBLIC_SDK_URLS[0]));
    // --check parses stdin only: no module linking, evaluation, SDK import/init or request.
    execFileSync(process.execPath,['--check','--input-type=module'],{input:source,timeout:5000,stdio:['pipe','pipe','pipe']});
  }
});
