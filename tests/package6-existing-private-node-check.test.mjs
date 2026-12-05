import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {inspectP6ExistingPrivateNode,buildP6ExistingPrivateNodeCheck,P6_EXISTING_PRIVATE_NODE as P} from '../tools/package6-existing-private-node-check.mjs';
function fixture(){
  const rows=new Map(),calls=[];
  const stat=(kind,mode,size=1n)=>({uid:1000n,mode,size,ino:1n,dev:1n,mtimeNs:2n,ctimeNs:3n,isDirectory:()=>kind==='dir',isFile:()=>kind==='file',isSymbolicLink:()=>false});
  for(const [i,p] of ['/home','/home/jvpanettiere',P.root,P.root+'/tools',P.root+'/tools/node',P.root+'/tools/node/bin'].entries())rows.set(p,stat('dir',i===0?0o755n:0o700n));
  const data=new Map([[P.root+'/STARTED',Buffer.from('P8_PRIVATE_TOOLCHAIN_STARTED\n')],[P.root+'/RESULT',Buffer.from('P8_PRIVATE_TOOLCHAIN_PASS\n')],[P.root+'/manifest.json',Buffer.from('{}')],[P.node,{byteLength:P.bytes}]]);
  for(const [p,b]of data)rows.set(p,stat('file',p===P.node?0o700n:0o600n,BigInt(b.byteLength)));
  const io={lstatSync:p=>{calls.push(p);if(!rows.has(p))throw 0;return {...rows.get(p)};},realpathSync:p=>p,readFileSync:p=>data.get(p)};
  return {rows,data,calls,io,options:{runtime:{platform:'linux',version:P.version,execPath:P.node,uid:1000},io,hash:b=>b===data.get(P.node)?P.sha256:P.manifestSha256}};
}
test('existing private Node subset checks markers/manifest/binary and no full-tree or workflow credit',()=>{
  const f=fixture();assert.deepEqual(inspectP6ExistingPrivateNode(f.options),{status:'NODE_SUBSET_VERIFIED_ONLY',stage:'COMPLETE',fullTreeVerified:false,workerLaunched:false,workflowAccepted:false});
  assert.equal(f.calls.some(p=>p.includes('pnpm')||p.includes('gcloud')),false);
});
test('wrong host, missing/mutable private paths, markers, hashes and raced snapshots deny',()=>{
  for(const change of [f=>f.options.runtime.execPath='/shared/node',f=>f.options.runtime.version='v26.13.0',f=>f.options.runtime.uid=0,
    f=>f.rows.get(P.root).mode=0o777n,f=>f.rows.get(P.node).mode=0o777n,f=>f.rows.get(P.node).uid=2n,
    f=>f.rows.get(P.node).isSymbolicLink=()=>true,f=>f.data.set(P.root+'/RESULT',Buffer.from('NOT_PASS\n')),
    f=>f.options.hash=()=> 'bad',f=>{const read=f.io.readFileSync;f.io.readFileSync=p=>{const value=read(p);f.rows.get(p).ctimeNs++;return value;};}
  ]){const f=fixture();change(f);assert.equal(inspectP6ExistingPrivateNode(f.options).status,'DENIED');}
});
test('read bounds and parent identity changes refuse before acceptance',()=>{
  const large=fixture();large.rows.get(P.node).size=BigInt(P.bytes)+1n;assert.equal(inspectP6ExistingPrivateNode(large.options).stage,'NODE_STAT');
  const f=fixture(),read=f.io.readFileSync;f.io.readFileSync=p=>{const result=read(p);if(p===P.node)f.rows.get(P.root).ino++;return result;};assert.equal(inspectP6ExistingPrivateNode(f.options).stage,'DIR_STABLE');
});
test('source-only command parses, roundtrips shell quoting and has no write/worker/API command',()=>{
  const b=buildP6ExistingPrivateNodeCheck();new vm.Script(b.javascript);
  const quoted=b.command.slice(b.command.indexOf(" -e '")+5,-6);
  assert.equal(quoted.replaceAll("'\\''","'"),b.javascript);assert.ok(b.command.includes('exec -c '+P.node));
  assert.equal(b.executionReady,false);assert.ok(b.commandBytes<10000);
  assert.doesNotMatch(b.javascript,/\.(?:write\w*|mkdir\w*|chmod\w*|unlink\w*|spawn|fetch)\s*\(/);
  assert.doesNotMatch(b.command,/gcloud|print-access-token|firebase|pnpm|26\.13/);
});
