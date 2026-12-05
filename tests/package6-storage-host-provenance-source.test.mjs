import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {inspectStorageHostProvenance as inspect,formatStorageHostProvenance as format,buildStorageHostProvenanceSource as build} from '../tools/package6-storage-host-provenance-source.mjs';
function fixture(){let statCalls=0,reads=0;const stat={size:4n,ino:1n,dev:1n,mtimeNs:1n,isFile:()=>true,isSymbolicLink:()=>false};
  const runtime={platform:'linux',node:'v26.13.0',execPath:'/usr/bin/node',pid:123};
  const io={realpathSync:()=>'/usr/bin/node',lstatSync:()=>{statCalls++;return {...stat};},readFileSync:()=>{reads++;return Buffer.alloc(4);}};
  return {runtime,io,stat,hash:()=>'a'.repeat(64),counts:()=>({reads,statCalls})};}
const check=f=>inspect(f.runtime,f.io,f.hash);
test('current versions are observed without adoption, with stable self-file identity and bounded fixed output',()=>{
  for(const version of ['v26.13.0','v22.23.2','v24.1.0']){const f=fixture();f.runtime.node=version;const r=check(f);
    assert.equal(r.status,'OBSERVED');assert.equal(r.node,version);assert.equal(r.toolAdopted,false);assert.equal(r.stage,'COMPLETE');assert.ok(Buffer.byteLength(format(r))<=512);assert.ok(format(r).endsWith('|DONE'));}
});
test('every guard that can reject the self-file reports its own stage without raw exceptions',()=>{
  const cases=[['INPUT',f=>{f.runtime=null;}],['PLATFORM',f=>{f.runtime.platform='win32';}],['VERSION_SHAPE',f=>{f.runtime.node='PRIVATE\n';}],
    ['REALPATH',f=>{f.io.realpathSync=()=>{throw Error('PRIVATE');};}],['PATH_SHAPE',f=>{f.io.realpathSync=()=>'/'+ 'x'.repeat(161);}],
    ['STAT',f=>{f.io.lstatSync=()=>{throw Error('PRIVATE');};}],['FILE_TYPE',f=>{f.stat.isFile=()=>false;}],
    ['FILE_SIZE',f=>{f.stat.size=150319297n;}],['READ',f=>{f.io.readFileSync=()=>{throw Error('PRIVATE');};}],
    ['READ_SIZE',f=>{f.io.readFileSync=()=>Buffer.alloc(3);}],['RESTAT',f=>{let n=0;f.io.lstatSync=()=>{if(n++)throw Error('PRIVATE');return {...f.stat};};}],
    ['STABLE',f=>{let n=0;f.io.lstatSync=()=>({...f.stat,ino:BigInt(++n)});}],['HASH',f=>{f.hash=()=> 'PRIVATE';}],['PID',f=>{f.runtime.pid=-1;}]];
  for(const [stage,alter]of cases){const f=fixture();alter(f);const r=check(f);assert.equal(r.status,'STOP',stage);assert.equal(r.stage,stage);assert.equal(format(r).includes('PRIVATE'),false);assert.ok(Buffer.byteLength(format(r))<=512);}
});
test('oversized binary is identified without reading it and changed versions remain observations only',()=>{
  const f=fixture();f.stat.size=150319297n;const r=check(f);assert.equal(r.fileBytes,'150319297');assert.equal(f.counts().reads,0);
  const g=fixture();g.runtime.node='v22.0.0';assert.equal(check(g).node,'v22.0.0');assert.equal(check(g).toolAdopted,false);
});
test('exact observed executable size reaches read admission, one byte more never reads and no oversized buffer is allocated',()=>{
  const f=fixture();f.stat.size=150319296n;let reads=0;f.io.readFileSync=()=>{reads++;throw Error('PRIVATE simulated read');};
  assert.equal(check(f).stage,'READ');assert.equal(reads,1);
  const g=fixture();g.stat.size=150319297n;assert.equal(check(g).stage,'FILE_SIZE');assert.equal(g.counts().reads,0);
});
test('new command parses without execution and has only core source, no child credential or network operation',()=>{
  const b=build();new vm.Script(b.source);assert.equal(b.executed,false);assert.equal(b.toolAdopted,false);assert.ok(b.command.startsWith("node -e '"));
  assert.equal(b.command.slice("node -e '".length,-1).replaceAll("'\\''","'"),b.source,'POSIX single-quote encoding must preserve the exact source');
  assert.ok(b.source.includes("||line==='P6_STORAGE_HOST_V2|STOP|OUTPUT_CAP|DONE'"));
  for(const word of ['gcloud','fetch(','spawn(','https','writeFile','process.env','setTimeout'])assert.equal(b.source.includes(word),false,word);
});
test('output budget includes console newline and cap fallback remains an explicit STOP',()=>{
  const base=Buffer.byteLength(format({padding:''})),padding='x'.repeat(511-base);
  assert.equal(Buffer.byteLength(format({padding}))+1,512);
  assert.equal(format({padding:padding+'x'}),'P6_STORAGE_HOST_V2|STOP|OUTPUT_CAP|DONE');
});
