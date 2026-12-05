// In-memory composition of the actual current host. Not SDK, HTTP, Storage,
// Firestore isolation, native ownership, durable recovery or browser evidence.
import assert from 'node:assert/strict';
import {Readable} from 'node:stream';
import {buildDocumentInitiationSource} from '../../tools/package6-document-initiation-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './package6-document-server-fixture.mjs';
export function createDocumentJourneyFixture(options){
  const f=createDocumentServerFixture(options),objects=new Map(),sessions=new Map();
  let generation=100,sessionSequence=0,puts=0,copies=0,metadataUpdates=0,deleteAttempts=0,signedDownloads=0;
  const key=(bucket,path)=>bucket+'/'+path;
  const rawCollection=f.db.collection.bind(f.db);
  f.db.collection=name=>{const collection=rawCollection(name);return {doc:id=>{
    const ref=collection.doc(id);return {...ref,async update(patch){assert.ok(f.rows.has(ref.path));
      const changes=[{kind:'direct-update',path:ref.path,value:patch}],receipt=f.beforeWrites(changes);
      f.rows.set(ref.path,{...f.rows.get(ref.path),...patch});f.mutations.push(changes[0]);f.afterWrites(receipt,changes);}};
  }};};
  function rawFile(bucket,path,options={}){
    const requireObject=()=>{const value=objects.get(key(bucket,path));assert.ok(value,'expected modeled upload object');if(options.generation!==undefined)assert.equal(String(options.generation),value.metadata.generation);return value;};
    return {name:path,bucket:{name:bucket},
      async createResumableUpload(spec){
        assert.equal(bucket,f.options.expectedBucket);assert.ok(new RegExp('^quarantine/newHireIntakes/'+f.intakeId+'/(payrollIdUploads|certUploads)/').test(path));
        assert.equal(spec.metadata.metadata.palSecurityStatus,'quarantine');
        assert.deepEqual(spec.preconditionOpts,{ifGenerationMatch:0});
        const url='https://upload.example.invalid/p6-session-'+(++sessionSequence);sessions.set(url,{bucket,path,spec,used:false});return [url];
      },
      async getMetadata(){return [structuredClone(requireObject().metadata)];},
      async download(spec){const value=requireObject();return [Buffer.from(value.bytes.subarray(spec.start,spec.end+1))];},
      createReadStream(spec){const value=requireObject();assert.equal(spec.validation,false);return Readable.from([Buffer.from(value.bytes)]);},
      async setMetadata(patch){const value=requireObject();value.metadata={...value.metadata,...structuredClone(patch),metageneration:String(Number(value.metadata.metageneration)+1)};metadataUpdates++;return [structuredClone(value.metadata)];},
      async copy(target,spec,fixtureResponse){
        assert.ok(fixtureResponse===undefined||fixtureResponse==='SYNTHETIC_TERMINAL_RESOURCE');
        const value=requireObject();assert.equal(spec.preconditionOpts.ifSourceGenerationMatch,Number(value.metadata.generation));assert.equal(spec.preconditionOpts.ifGenerationMatch,0);
        assert.equal(target.bucket.name,f.options.expectedScanBucket);const targetKey=key(target.bucket.name,target.name);assert.equal(objects.has(targetKey),false);
        copies++;const metadata={name:target.name,generation:String(++generation),metageneration:'1',size:String(value.bytes.length),
          contentType:spec.contentType,cacheControl:spec.cacheControl,metadata:structuredClone(spec.metadata)};
        objects.set(targetKey,{bytes:Buffer.from(value.bytes),metadata});
        // Explicit synthetic protocol projection from this very fake rewrite,
        // not a target File handle or a subsequent unrelated getMetadata.
        return fixtureResponse===undefined?[target]:[target,{kind:'storage#rewriteResponse',done:true,objectSize:metadata.size,totalBytesRewritten:metadata.size,
          resource:{bucket:target.bucket.name,name:target.name,generation:metadata.generation,metageneration:metadata.metageneration,size:metadata.size,contentType:metadata.contentType}}];
      },
      async getSignedUrl(){signedDownloads++;throw Error('MODEL_DOWNLOAD_NOT_CONFIGURED');},
      async delete(){deleteAttempts++;throw Error('MODEL_DELETE_NOT_ALLOWED');}
    };
  }
  f.storage.bucket=name=>({name,file:(path,options)=>rawFile(name,path,options)});
  const routes=loadDocumentHost(buildDocumentInitiationSource())(f.options);f.enable();
  return {...f,routes,
    async put(url,file,contentType,fixtureResponse){
      // Explicit synthetic service-response mode for the composed journal test.
      // It constructs metadata inside THIS fake creation, never from a later
      // unrelated readback. Not an actual HTTP response or native receipt.
      assert.ok(fixtureResponse===undefined||fixtureResponse==='SYNTHETIC_TERMINAL_RESOURCE');
      const session=sessions.get(url);assert.ok(session,'only current issued modeled session');assert.equal(session.used,false,'no second PUT');
      const bytes=Buffer.isBuffer(file)?Buffer.from(file):Buffer.from(await file.arrayBuffer());
      assert.equal(contentType,session.spec.metadata.contentType);assert.equal(objects.has(key(session.bucket,session.path)),false);
      session.used=true;puts++;
      const resource={...structuredClone(session.spec.metadata),name:session.path,
        generation:String(++generation),metageneration:'1',size:String(bytes.length),contentType};
      objects.set(key(session.bucket,session.path),{bytes,metadata:resource});
      return fixtureResponse===undefined?{status:200}:{status:200,data:{bucket:session.bucket,...structuredClone(resource)}};
    },
    counts(){return {uploadSessions:sessionSequence,puts,copies,metadataUpdates,deleteAttempts,signedDownloads,
      recordedUploads:f.rows.get('sensitiveIntakeVaults/'+f.intakeId)?.payrollIdFiles?.length??0,mutations:f.mutations.length};},
    objectEntries(){return [...objects].map(([path,value])=>({path,metadata:structuredClone(value.metadata),bytes:Buffer.from(value.bytes)}));}
  };
}
