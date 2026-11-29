import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {buildTargetedUploadCorrectionSource} from '../tools/package6-targeted-upload-correction-source.mjs';
import {buildTargetedUploadSourceArchive,PROSPECTIVE_UPLOAD_BUILDER} from '../tools/package6-targeted-upload-source-archive.mjs';

const source=buildTargetedUploadCorrectionSource();
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const rejected=files=>assert.throws(()=>buildTargetedUploadSourceArchive(files),/^Error: P6_TARGETED_UPLOAD_ARCHIVE_DENIED$/);

test('source archive independently decodes to the exact eleven current files with safe tar headers',()=>{
  const {archive,manifest}=buildTargetedUploadSourceArchive();
  const tar=gunzipSync(archive,{maxOutputLength:262144});
  assert.equal(archive.length,manifest.gzip.bytes);assert.equal(hash(archive),manifest.gzip.sha256);
  assert.equal(tar.length,manifest.tar.bytes);assert.equal(hash(tar),manifest.tar.sha256);
  let offset=0;const members=[];
  while(tar.subarray(offset,offset+512).some(byte=>byte!==0)){
    const header=tar.subarray(offset,offset+512);
    const text=(at,size)=>header.subarray(at,at+size).toString('ascii').replace(/\0.*$/s,'').trim();
    const name=text(0,100),size=parseInt(text(124,12),8),checksum=parseInt(text(148,8),8);
    assert.equal(checksum,[...header].reduce((sum,byte,index)=>sum+(index>=148&&index<156?32:byte),0));
    assert.equal(text(257,6),'ustar');assert.equal(text(263,2),'00');
    assert.equal(header[156],48);assert.equal(text(157,100),'');assert.equal(text(345,155),'');
    assert.equal(parseInt(text(100,8),8),0o644);
    for(const [at,width] of [[108,8],[116,8],[136,12]])assert.equal(parseInt(text(at,width),8),0);
    assert.ok(Object.hasOwn(source.files,name));assert.ok(!members.includes(name));
    const data=tar.subarray(offset+512,offset+512+size);
    assert.deepEqual(data,Buffer.from(source.files[name]));
    assert.equal(hash(data),source.manifest.files.find(row=>row.path===name).sha256);
    const padding=(512-size%512)%512;
    assert.ok(tar.subarray(offset+512+size,offset+512+size+padding).every(byte=>byte===0));
    members.push(name);offset+=512+size+padding;
  }
  assert.equal(tar.length-offset,1024);assert.ok(tar.subarray(offset).every(byte=>byte===0));
  assert.deepEqual(members,Object.keys(source.files).sort());assert.equal(members.length,11);
  assert.equal(manifest.contentBytes,Object.values(source.files).reduce((sum,text)=>sum+Buffer.byteLength(text),0));
});

test('archive bytes do not depend on caller file order and current tag evidence does not grant execution',()=>{
  const one=buildTargetedUploadSourceArchive(),two=buildTargetedUploadSourceArchive(Object.fromEntries(Object.entries(source.files).reverse()));
  assert.deepEqual(one.archive,two.archive);assert.equal(one.manifest.executionReady,false);assert.equal(one.manifest.deploymentReady,false);
  assert.match(PROSPECTIVE_UPLOAD_BUILDER.image,/@sha256:2eb018dc5c3c107ee840e305ad03864e8d58e7ece011ffb1072fb4adb04892d5$/);
  assert.equal(one.manifest.builder,PROSPECTIVE_UPLOAD_BUILDER);
  assert.equal(one.manifest.files.find(row=>row.path==='pnpm-workspace.yaml').sha256,source.manifest.files.find(row=>row.path==='pnpm-workspace.yaml').sha256);
});

test('extra, missing, traversal, credential, hidden and accessor entries cannot enter a source transfer',()=>{
  for(const name of ['.env','credentials.json','../index.js','node_modules/sdk.js'])rejected({...source.files,[name]:'not included'});
  const missing={...source.files};delete missing['pnpm-workspace.yaml'];rejected(missing);
  const hidden={...source.files};Object.defineProperty(hidden,'.env',{value:'not included',enumerable:false});rejected(hidden);
  const symbol={...source.files,[Symbol('extra')]:'not included'};rejected(symbol);
  let reads=0;const accessor={...source.files};Object.defineProperty(accessor,'index.js',{get(){reads++;throw Error('PRIVATE');}});
  rejected(accessor);assert.equal(reads,0);
});

test('any changed source, lock, startup or workspace byte fails before producing an archive',()=>{
  for(const name of Object.keys(source.files)){
    const bytes=source.files[name],changed=(bytes[0]==='X'?'Y':'X')+bytes.slice(1);
    rejected({...source.files,[name]:changed});
  }
  rejected({...source.files,'index.js':{type:'symlink',target:'../private'}});
  rejected(Object.create(source.files));
});
