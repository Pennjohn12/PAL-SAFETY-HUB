import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {inspectP6MetadataPreflight,buildP6MetadataPreflightReadOnlyDiagnostic} from '../tools/package6-storage-metadata-preflight-diagnostic.mjs';
const root='/home/jvpanettiere/pal-p6-storage-target-metadata-r01',node='/usr/local/nvm/versions/node/v26.13.0/bin/node';
const nodeHash='0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b';
const inspect=f=>{const {rows,...ports}=f;return inspectP6MetadataPreflight(ports);};
function fixture(){
  const runtime={platform:'linux',version:'v26.13.0',execPath:node,uid:1000};
  const manifest={root,files:['worker.mjs','collector.mjs','worker-contract.mjs'].map(name=>({path:root+'/'+name,bytes:1,sha256:'a'.repeat(64)}))};
  const rows=new Map([...manifest.files,{path:node,bytes:150319296,sha256:nodeHash}].map(p=>[p.path,{...p,uid:1000n,mode:p.path===node?0o755n:0o600n}]));
  const io={realpathSync:p=>p,lstatSync:(p,options)=>{
    if(!options)return {isDirectory:()=>true,isSymbolicLink:()=>false,uid:1000,mode:p===root?0o700:0o755};
    const r=rows.get(p);return {isFile:()=>true,isSymbolicLink:()=>false,size:BigInt(r.bytes),mode:r.mode,uid:r.uid,ino:1n,dev:1n,mtimeNs:1n};
  },readFileSync:p=>({byteLength:rows.get(p).bytes,path:p})};
  const hash=b=>rows.get(b.path).sha256;
  return {runtime,manifest,rows,io,hash};
}
test('same strict guards accept modeled private inputs without allocating or reading native executable',()=>{
  const f=fixture(),r=inspect(f);assert.equal(r.status,'GUARDS_PASS_ONLY');assert.equal(r.workerLaunched,false);assert.equal(r.executionQualified,false);
});
test('host and manifest denials have assertion-specific codes',()=>{
  for(const [field,value,stage] of [['platform','win32','HOST_PLATFORM'],['version','v22.23.2','HOST_VERSION'],['execPath','/wrong','HOST_EXEC'],['uid',0,'HOST_UID']]){
    const f=fixture();f.runtime[field]=value;assert.equal(inspect(f).stage,stage);
  }
  const f=fixture();f.manifest.files.reverse();assert.equal(inspect(f).stage,'FILE0_PIN');
});
test('node group-write restriction remains strict and distinguishable, not a confirmed historical cause',()=>{
  const f=fixture();f.rows.get(node).mode=0o775n;const r=inspect(f);assert.equal(r.stage,'NODE_MODE');assert.equal(r.status,'DENIED');
});
test('each file snapshot path type size mode ownership content and version denial remains distinct',()=>{
  for(const index of [0,1,2,3])for(const issue of ['REALPATH','STAT','TYPE','SIZE','MODE','OWNER_PRIVATE','READ','RESTAT','STABLE','HASH']){
    if(index===3&&issue==='OWNER_PRIVATE')continue;
    const f=fixture(),path=index===3?node:f.manifest.files[index].path,label=index===3?'NODE':'FILE'+index;
    const baseStat=f.io.lstatSync,baseRead=f.io.readFileSync,baseReal=f.io.realpathSync,baseHash=f.hash;let calls=0;
    f.io.realpathSync=p=>p===path&&issue==='REALPATH'?'/changed':baseReal(p);
    f.io.lstatSync=(p,o)=>{if(p!==path||!o)return baseStat(p,o);calls++;
      if((issue==='STAT'&&calls===1)||(issue==='RESTAT'&&calls===2))throw Error('RAW_PROVIDER_DETAIL');
      const r=baseStat(p,o);if(issue==='TYPE')r.isFile=()=>false;if(issue==='SIZE')r.size++;
      if(issue==='MODE')r.mode=0o666n;if(issue==='OWNER_PRIVATE')r.uid=999n;
      if(issue==='STABLE'&&calls===2)r.ino++;return r;};
    f.io.readFileSync=p=>{if(p===path&&issue==='READ')throw Error('RAW_PROVIDER_DETAIL');return baseRead(p);};
    f.hash=b=>b.path===path&&issue==='HASH'?'0'.repeat(64):baseHash(b);
    const r=inspect(f);assert.equal(r.stage,label+'_'+issue);assert.equal(r.status,'DENIED');assert.equal(JSON.stringify(r).includes('RAW_PROVIDER_DETAIL'),false);
  }
});
test('input accessors proxies and absent ports stay inside sanitized INPUT boundary',()=>{
  let getters=0;for(const options of [undefined,null,[],{...fixture(),get hash(){getters++;throw Error('RAW_PROVIDER_DETAIL');}},new Proxy({},{getPrototypeOf(){throw Error('RAW_PROVIDER_DETAIL');}})]){
    const r=inspectP6MetadataPreflight(options);assert.equal(r.status,'DENIED');assert.equal(r.stage,'INPUT');
  }
  assert.equal(getters,0);
});
test('directory/root ownership and privacy denials do not relax original checks',()=>{
  for(const index of [0,1,2])for(const issue of ['STAT','TYPE','MODE']){
    const f=fixture(),target=['/home','/home/jvpanettiere',root][index],base=f.io.lstatSync;
    f.io.lstatSync=(p,o)=>{if(p!==target||o)return base(p,o);if(issue==='STAT')throw Error('PRIVATE');const r=base(p,o);if(issue==='TYPE')r.isDirectory=()=>false;if(issue==='MODE')r.mode=0o777;return r;};
    assert.equal(inspect(f).stage,'DIR'+index+'_'+issue);
  }
  for(const issue of ['OWNER','PRIVATE']){const f=fixture(),base=f.io.lstatSync;f.io.lstatSync=(p,o)=>{const r=base(p,o);if(p===root&&!o){if(issue==='OWNER')r.uid=999;else r.mode=0o750;}return r;};assert.equal(inspect(f).stage,'ROOT_'+issue);}
});
test('read-only diagnostic source parses and roundtrips quotes without any worker file write or process probe',()=>{
  const result=buildP6MetadataPreflightReadOnlyDiagnostic();new vm.Script(result.javascript); // PARSE ONLY
  const text=result.command.slice(result.command.indexOf(" -e '")+5,-6).replaceAll("'\\''","'");assert.equal(text,result.javascript);
  assert.equal(result.readOnly,true);assert.equal(result.workerLaunches,0);assert.equal(result.processProbes,0);
  assert.equal(result.names.length,8);assert.equal(result.files.length,3);
  assert.doesNotMatch(result.javascript,/writeFile|writeSync|openSync|mkdir|unlink|rmSync|spawn\(|process.kill|child_process|fetch\(|gcloud/);
  assert.match(result.javascript,/Buffer.byteLength\(line\)\+1>512/);assert.match(result.javascript,/JSON.stringify\(\{\.\.\.result,present\}\)/);
});
