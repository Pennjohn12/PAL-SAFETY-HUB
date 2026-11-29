import test from 'node:test';
import assert from 'node:assert/strict';
import {PassThrough} from 'node:stream';
import {qualifyUploadReadbackMethods} from '../tools/package6-upload-readback-sdk-qualifier.mjs';
class Stamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(d){const m=d.getTime(),s=Math.floor(m/1000);return new Stamp(s,(m-s*1000)*1000000);}}
function fixture({wrongPath=false,readError=false,responseThrow=false,closeError=false}={}){
  const live=[],credential={synthetic:true};let calls=0,closed=0;
  const apps={getApps:()=>[...live],initializeApp:options=>{const app={options};live.push(app);return app;},deleteApp:async()=>{closed++;live.length=0;if(closeError)throw Error('private app close');}};
  class File{
    constructor(bucket,name,options){Object.assign(this,{bucket,name:wrongPath?name+'-wrong':name,storage:bucket.parent,baseUrl:'/o',id:encodeURIComponent(name),generation:Number(options.generation)});}
    getMetadata(){calls++;return new Promise((resolve,reject)=>this.storage.request({uri:`b/${this.bucket.name}/o/${this.id}`,qs:{generation:this.generation}},(e,m,r)=>e?reject(e):resolve([m,r])));}
    createReadStream(options){assert.deepEqual(options,{start:0,end:8});const output=new PassThrough();
      const request=this.requestStream({uri:'',qs:{alt:'media',generation:this.generation},headers:{'Accept-Encoding':'gzip','Cache-Control':'no-store',Range:'bytes=0-8'}});
      request.on('error',e=>output.destroy(e));request.on('response',body=>{if(responseThrow)throw Error('private response callback');if(readError){output.destroy(Error('private stream failure'));return;}body.pipe(output);});request.resume();return output;}
  }
  const storage={getStorage:app=>{const parent={};return {app,bucket:name=>{const bucket={name,parent};bucket.file=(path,options)=>new File(bucket,path,options);return bucket;}};}};
  return {ports:{apps,storage,Timestamp:Stamp,syntheticCredential:credential},calls:()=>calls,closed:()=>closed};
}
test('new readback qualifier exercises two objects, four metadata replies and eighteen bytes through synthetic native-shaped ports',async()=>{
  const f=fixture(),result=await qualifyUploadReadbackMethods(f.ports);assert.equal(result.readbackCases,2);assert.equal(result.metadataReplies,4);assert.equal(result.streamReplies,2);assert.equal(result.streamBytes,18);assert.equal(result.appsRemaining,0);assert.equal(result.storageOwnershipQualified,false);assert.equal(f.calls(),4);assert.equal(f.closed(),1);
});
test('wrong owned file and failed read preserve fixed stage and close created app without raw provider text',async()=>{
  for(const flags of [{wrongPath:true},{readError:true},{responseThrow:true}]){const f=fixture(flags);await assert.rejects(qualifyUploadReadbackMethods(f.ports),e=>/^P6_UPLOAD_READBACK_PRIMARY_SOURCE_READ\|CLOSURE_PASS\|ASSERTION_(BIND|STREAM_RESPONSE)$/.test(e.message));assert.equal(f.closed(),1);}
});
test('missing credential dispatches nothing and app closure failure remains separately visible',async()=>{
  const absent=fixture();absent.ports.syntheticCredential=null;await assert.rejects(qualifyUploadReadbackMethods(absent.ports),/PRIMARY_INITIAL\|CLOSURE_PASS/);assert.equal(absent.calls(),0);assert.equal(absent.closed(),0);
  const failed=fixture({closeError:true});await assert.rejects(qualifyUploadReadbackMethods(failed.ports),/PRIMARY_NONE\|CLOSURE_FAILED/);
});
