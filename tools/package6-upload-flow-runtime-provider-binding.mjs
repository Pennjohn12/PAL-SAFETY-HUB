// INACTIVE fixed-fixture facade. No SDK imports, app/provider construction,
// method dispatch, listeners or timers at construction. Trusted host inputs
// are not browser authority; native routing/durability remain unqualified.
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {isDeepStrictEqual} from 'node:util';
import {validateUploadFlowWritePaths} from './package6-upload-flow-runtime-plan.mjs';
import {checkUploadFlowObjectMutationRequest} from './package6-upload-flow-runtime-mutation-contract.mjs';
import {checkUploadFlowRewriteRequest} from './package6-upload-flow-runtime-copy-contract.mjs';
const denied=()=>Error('P6_UPLOAD_PROVIDER_BINDING_DENIED');
const safe=fn=>{try{return fn();}catch{throw denied();}};
const own=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;};
function method(value,key){for(let p=Object.getPrototypeOf(value),n=0;p&&n<8;p=Object.getPrototypeOf(p),n++){
  const d=Object.getOwnPropertyDescriptor(p,key);if(d){if(!Object.hasOwn(d,'value'))throw denied();return d.value;}}throw denied();}
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)throw denied();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))throw denied();return [key,d.value];}));
}
function data(value,depth=0){
  if(depth>3)throw denied();if(typeof value==='string'){if(value.length>2048)throw denied();return value;}
  if(typeof value==='number'&&Number.isSafeInteger(value))return value;
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw denied();
  const keys=Reflect.ownKeys(value);if(keys.length>12||keys.some(key=>typeof key!=='string'||['__proto__','constructor','prototype'].includes(key)))throw denied();
  return Object.fromEntries(keys.map(key=>[key,data(own(value,key),depth+1)]));
}
function version(value){if(typeof value!=='string'||! /^[1-9][0-9]{0,39}$/.test(value))throw denied();return value;}
function generation(value){version(value);const number=Number(value);if(!Number.isSafeInteger(number)||String(number)!==value)throw denied();return number;}
const methodNames=['providerBucket','storageBucket','bucketFile','bucketRequest','fileRequest','fileStart','fileSave',
  'fileGetMetadata','fileCreateReadStream','fileSetMetadata','fileCopy','fileDelete','storageRequest'];
const fileMethods={request_:'fileRequest',startSimpleUpload_:'fileStart',save:'fileSave',getMetadata:'fileGetMetadata',
  createReadStream:'fileCreateReadStream',setMetadata:'fileSetMetadata',copy:'fileCopy',delete:'fileDelete'};
const cacheControl='private, no-store, max-age=0';
export function createUploadFlowRuntimeProviderBinding(options){
  try{return bind(options);}catch{throw denied();}
}
function bind(options){
  const {assembly,app,provider,FileType,StorageType,methods:provided}=exact(options,['assembly','app','provider','FileType','StorageType','methods']);
  const methods=Object.freeze(exact(provided,methodNames));if(!Object.values(methods).every(value=>typeof value==='function'))throw denied();
  const plan=own(assembly,'plan');validateUploadFlowWritePaths(plan,[]);
  const observed=Object.fromEntries(['createSourceObject','patchSourceObject','copySourceObject','witnessedCopyReceipt'].map(key=>[key,own(assembly,key)]));
  if(!Object.values(observed).every(value=>typeof value==='function')||typeof FileType!=='function'||typeof StorageType!=='function')throw denied();
  // Exact retained Admin14.5 backing fields. Never invoke app/options getters
  // or inspect credentials. StorageType is Google Storage, NOT Admin Storage.
  const appOptions=own(app,'options_'),storage=own(provider,'storageClient'),retry=own(storage,'retryOptions');
  let closed=false,unsafe=false,pending=0,createAttempted=false,created=null,patched=null,copied=null,copyMetadata=null,cleanupPrepared=false;
  const failures=[],buckets=new Map(),privateFiles=new WeakMap(),streams=new Set();
  const note=code=>{unsafe=true;if(!failures.includes(code))failures.push(code);};
  function base(){
    if(closed||unsafe||own(app,'options_')!==appOptions||own(appOptions,'projectId')!==plan.project||own(appOptions,'storageBucket')!==plan.objects[0].bucket
      ||own(provider,'appInternal')!==app||own(provider,'storageClient')!==storage||Object.getPrototypeOf(storage)!==own(StorageType,'prototype')
      ||own(storage,'projectId')!==plan.project||own(storage,'retryOptions')!==retry||own(retry,'autoRetry')!==false)throw denied();
    for(const [object,key,expected] of [[provider,'bucket',methods.providerBucket],[storage,'bucket',methods.storageBucket],[storage,'request',methods.storageRequest]])
      if(Object.hasOwn(object,key)||method(object,key)!==expected)throw denied();
  }
  base(); // Identity/descriptor checks only, no provider method calls.
  function nativeBucket(index){
    base();let bucket=buckets.get(index);
    if(!bucket){bucket=methods.providerBucket.call(provider,plan.objects[index].bucket);base();buckets.set(index,bucket);}
    if(own(bucket,'parent')!==storage||own(bucket,'name')!==plan.objects[index].bucket
      ||Object.hasOwn(bucket,'file')||method(bucket,'file')!==methods.bucketFile||method(bucket,'request')!==methods.bucketRequest)throw denied();
    return bucket;
  }
  function fileScope(row){
    base();const {file,bucket,index,gen}=row;
    if(Object.getPrototypeOf(file)!==own(FileType,'prototype')||own(file,'bucket')!==bucket||own(file,'storage')!==storage
      ||own(bucket,'parent')!==storage||own(bucket,'name')!==plan.objects[index].bucket||own(file,'name')!==plan.objects[index].path
      ||own(file,'baseUrl')!=='/o'||own(file,'id')!==encodeURIComponent(plan.objects[index].path))throw denied();
    if(gen===null?Object.hasOwn(file,'generation'):own(file,'generation')!==gen)throw denied();
    for(const [key,expected] of Object.entries(fileMethods))if(Object.hasOwn(file,key)||method(file,key)!==methods[expected])throw denied();
  }
  function nativeFile(index,gen){
    const bucket=nativeBucket(index),file=gen===null?methods.bucketFile.call(bucket,plan.objects[index].path)
      :methods.bucketFile.call(bucket,plan.objects[index].path,{generation:gen});
    const row={file,bucket,index,gen};fileScope(row);return row;
  }
  const initialMetadata=()=>({palUploadAuthorization:plan.request.authorizationId,palSecurityStatus:'quarantine'});
  const sourceBefore=()=>({bucket:plan.objects[0].bucket,name:plan.objects[0].path,generation:created.sourceGeneration,
    metageneration:created.metageneration,size:String(plan.expectedBytes.size),contentType:plan.expectedBytes.contentType,cacheControl,metadata:initialMetadata()});
  async function operation(fn){let started=false;try{base();if(cleanupPrepared)throw denied();pending++;started=true;
    const result=await fn();base();return result;}
    catch{note('OPERATION');throw denied();}finally{if(started)pending--;}}
  function snapshot(reply,row){
    if(!Array.isArray(reply)||reply.length<1||reply.length>2)throw denied();const raw=own(reply,'0');
    const value=Object.fromEntries(['bucket','name','generation','metageneration','size','contentType','cacheControl','metadata'].map(key=>[key,own(raw,key)]));
    if(value.bucket!==plan.objects[row.index].bucket||value.name!==plan.objects[row.index].path||generation(value.generation)!==row.gen
      ||value.size!==String(plan.expectedBytes.size)||value.contentType!==plan.expectedBytes.contentType||value.cacheControl!==cacheControl)throw denied();
    version(value.metageneration);value.metadata=Object.freeze(data(value.metadata));
    const expectedMeta=row.index===0?(patched?patched.metageneration:created.metageneration):own(copied.destination,'metageneration');
    const expectedCustom=row.index===0?{...initialMetadata(),...(patched?{palSha256:plan.expectedBytes.sha256}:{})}:copyMetadata;
    if(value.metageneration!==expectedMeta||!isDeepStrictEqual(value.metadata,expectedCustom)
      ||Object.values(value.metadata).some(item=>typeof item!=='string'))throw denied();return Object.freeze(value);
  }
  function collect(row,end,admit=()=>{}){
    fileScope(row);if(streams.size>=2)throw denied();
    const raw=methods.fileCreateReadStream.call(row.file,{start:0,end,validation:false});
    const get=(name)=>{const d=Object.getOwnPropertyDescriptor(raw??{},name);const value=d?own(raw,name):method(raw,name);if(typeof value!=='function')throw denied();return value;};
    const on=get('on'),remove=get('removeListener'),destroy=get('destroy');
    let settled=false,ended=false,sawClose=false,disposing=false,total=0,resolve,reject;
    const chunks=[],promise=new Promise((yes,no)=>{resolve=yes;reject=no;});
    const record={raw,cancel:()=>finish(true),dispose:()=>{if(disposing)return;disposing=true;try{destroy.call(raw);}catch{note('STREAM_DESTROY');}},closed:()=>sawClose};
    streams.add(record);
    function finish(failed){
      if(settled)return;settled=true;
      if(failed){note('STREAM');reject(denied());record.dispose();return;}
      try{fileScope(row);const bytes=Buffer.concat(chunks,total);
        if(!ended||!sawClose||total!==plan.expectedBytes.size||createHash('sha256').update(bytes).digest('hex')!==plan.expectedBytes.sha256)throw denied();
        resolve(bytes);
      }catch{note('STREAM');reject(denied());}
    }
    const dataEvent=chunk=>{try{fileScope(row);if(settled||ended||!Buffer.isBuffer(chunk)||total+chunk.length>plan.expectedBytes.size)throw denied();
      total+=chunk.length;chunks.push(Buffer.from(chunk));}catch{note('STREAM_DATA');finish(true);}};
    const endEvent=()=>{if(ended||settled){note('STREAM_END');return;}ended=true;if(sawClose)finish(false);};
    const closeEvent=()=>{if(sawClose){note('STREAM_CLOSE');return;}sawClose=true;if(!ended)finish(true);else finish(false);};
    const errorEvent=()=>{note('STREAM_ERROR');finish(true);};
    // Keep payload-free error/close observers even after consumption/disposal.
    // Late errors poison the binding; JS close is not transport cancellation.
    record.detach=()=>{for(const [name,fn] of [['data',dataEvent],['end',endEvent]])try{remove.call(raw,name,fn);}catch{note('STREAM_LISTENER');}};
    try{admit(record);for(const [name,fn] of [['error',errorEvent],['close',closeEvent],['end',endEvent],['data',dataEvent]]){
      if(settled)break;fileScope(row);on.call(raw,name,fn);fileScope(row);
    }}catch{finish(true);record.detach();}
    return promise;
  }
  function versionedSource(){if(!created)throw denied();return generation(created.sourceGeneration);}
  function facadeFile(index,path,options){
    return safe(()=>makeFacadeFile(index,path,options));
  }
  function makeFacadeFile(index,path,options){
    base();if(cleanupPrepared||path!==plan.objects[index].path)throw denied();
    let gen=index===0?versionedSource():null;
    if(options!==undefined){const supplied=exact(options,['generation']);gen=generation(supplied.generation);
      if(index!==0||gen!==versionedSource())throw denied();}
    const row=nativeFile(index,gen);
    const facade=Object.freeze({
      getMetadata:()=>operation(async()=>{
        let selected=row;
        if(index===1){if(!copied)throw denied();observed.witnessedCopyReceipt.call(assembly);selected=nativeFile(1,generation(own(copied.destination,'generation')));}
        fileScope(selected);const value=await methods.fileGetMetadata.call(selected.file);fileScope(selected);return Object.freeze([snapshot(value,selected)]);
      }),
      download:input=>operation(async()=>{if(index!==0)throw denied();const value=exact(input,['start','end']);if(value.start!==0||value.end!==31)throw denied();
        return Object.freeze([await collect(row,31)]);}),
      createReadStream:input=>safe(()=>{
        base();if(cleanupPrepared||index!==0||exact(input,['validation']).validation!==false)throw denied();fileScope(row);
        const output=new EventEmitter();output.on('error',()=>{});let cancelled=false,delivered=false,collector=null;
        const emit=(name,value)=>{try{output.emit(name,value);}catch{note('PUBLIC_LISTENER');}};
        const view=Object.freeze({on(name,fn){if(!['data','end','error','close'].includes(name)||typeof fn!=='function')throw denied();output.on(name,fn);return view;},
          destroy(){if(cancelled)return;cancelled=true;note('PUBLIC_STREAM_CANCEL');if(collector)collector.cancel();emit('error',denied());}});
        // The candidate attaches handlers in the same synchronous frame. This
        // queue begins only after explicit createReadStream, never at binding.
        queueMicrotask(async()=>{if(cancelled)return;try{
          const bytes=await operation(()=>collect(row,plan.expectedBytes.size-1,record=>{collector=record;}));base();if(cancelled)return;
          emit('data',bytes);base();if(cancelled)return;delivered=true;emit('end');
        }catch{note('PUBLIC_STREAM');if(!cancelled&&!delivered){cancelled=true;emit('error',denied());}}});
        return view;
      }),
      setMetadata:input=>operation(async()=>{
        if(index!==0||!created||patched)throw denied();const body=data(input);
        checkUploadFlowObjectMutationRequest(plan,{kind:'metadata',before:sourceBefore(),request:{method:'PATCH',uri:`o/${encodeURIComponent(path)}`,qs:{generation:gen},json:body}});
        fileScope(row);const receipt=await observed.patchSourceObject.call(assembly,{file:row.file,FileType,bucket:row.bucket,storage,expectedRequest:methods.fileRequest},
          ()=>methods.fileSetMetadata.call(row.file,body));fileScope(row);
        if(own(receipt,'sourceGeneration')!==created.sourceGeneration)throw denied();patched={sourceGeneration:created.sourceGeneration,metageneration:version(own(receipt,'metageneration'))};
      }),
      copy:(target,input)=>operation(async()=>{
        if(index!==0||!patched)throw denied();const destination=privateFiles.get(target);if(!destination||destination.index!==1||destination.gen!==null)throw denied();
        fileScope(row);fileScope(destination);const opts=exact(input,['preconditionOpts','contentType','cacheControl','metadata']),pre=exact(opts.preconditionOpts,['ifSourceGenerationMatch','ifGenerationMatch']);
        if(pre.ifSourceGenerationMatch!==gen||pre.ifGenerationMatch!==0)throw denied();
        const body={contentType:opts.contentType,cacheControl:opts.cacheControl,metadata:data(opts.metadata)};
        checkUploadFlowRewriteRequest(plan,{source:{...plan.objects[0],generation:created.sourceGeneration,metageneration:patched.metageneration,
          size:plan.expectedBytes.size,contentType:plan.expectedBytes.contentType,sha256:plan.expectedBytes.sha256},request:{method:'POST',
          uri:`/o/${encodeURIComponent(path)}/rewriteTo/b/${plan.objects[1].bucket}/o/${encodeURIComponent(plan.objects[1].path)}`,
          qs:{sourceGeneration:gen,ifGenerationMatch:0},json:body,headers:{}}});
        await observed.copySourceObject.call(assembly,{file:row.file,FileType,bucket:row.bucket,storage,expectedRequest:methods.bucketRequest},
          ()=>methods.fileCopy.call(row.file,destination.file,{...body,preconditionOpts:{...pre}}));fileScope(row);fileScope(destination);
        copied=observed.witnessedCopyReceipt.call(assembly);copyMetadata=data(body.metadata);
      })
    });privateFiles.set(facade,row);return facade;
  }
  const facade=Object.freeze({app,bucket:name=>safe(()=>{base();if(cleanupPrepared)throw denied();const index=plan.objects.findIndex(row=>row.bucket===name);if(index<0)throw denied();
    return Object.freeze({name,file:(path,options)=>facadeFile(index,path,options)});})});
  return Object.freeze({
    getStorage:target=>safe(()=>{base();if(cleanupPrepared||target!==app)throw denied();return facade;}),
    // Live provider lifecycle gate ONLY. The existing readback/delete owners
    // separately validate their native seams; owned delete intentionally adds
    // storage.request while invoking this gate. Do not use base() here or
    // mistake liveness for native identity/routing/interceptor attestation.
    // Future host must retain this through preview and destructive dispatch.
    assertHealthy(){if(closed||unsafe)throw denied();return true;},
    createSource:()=>operation(async()=>{
      if(createAttempted)throw denied();createAttempted=true;const row=nativeFile(0,0),bytes=Buffer.from(plan.expectedBytes.utf8);
      if(bytes.length!==9||createHash('sha256').update(bytes).digest('hex')!==plan.expectedBytes.sha256)throw denied();
      const receipt=await observed.createSourceObject.call(assembly,{file:row.file,FileType,bucket:row.bucket,storage,expectedRequest:methods.fileRequest,expectedStart:methods.fileStart},async()=>{
        const result=await methods.fileSave.call(row.file,bytes,{resumable:false,validation:false,preconditionOpts:{ifGenerationMatch:0},
          metadata:{contentType:plan.expectedBytes.contentType,cacheControl,metadata:initialMetadata()}});
        if(result!==undefined)throw denied();
      });fileScope(row);generation(own(receipt,'sourceGeneration'));created={sourceGeneration:own(receipt,'sourceGeneration'),metageneration:version(own(receipt,'metageneration'))};
      return Object.freeze({observed:true,ownershipCredit:false,executionReady:false});
    }),
    prepareCleanupOptions(){
      try{
        base();if(pending||!patched||cleanupPrepared||[...streams].some(row=>!row.closed()))throw denied();
        const receipt=observed.witnessedCopyReceipt.call(assembly),target=own(receipt,'destination');
        if(own(receipt,'sourceGeneration')!==created.sourceGeneration||own(receipt,'sourceMetageneration')!==patched.metageneration
          ||own(target,'bucket')!==plan.objects[1].bucket||own(target,'name')!==plan.objects[1].path)throw denied();
        const versions=[[created.sourceGeneration,patched.metageneration],[version(own(target,'generation')),version(own(target,'metageneration'))]];
        const readbacks=[],deletions=[];
        for(const [index,[gen,meta]] of versions.entries()){
          const row=nativeFile(index,generation(gen));
          readbacks.push(Object.freeze({file:row.file,FileType,bucket:row.bucket,storage,generation:gen,metageneration:meta,
            expectedGetMetadata:methods.fileGetMetadata,expectedCreateReadStream:methods.fileCreateReadStream}));
          deletions.push(Object.freeze({file:row.file,FileType,bucket:row.bucket,storage,StorageType,expectedDelete:methods.fileDelete,
            expectedRequest:methods.storageRequest,expectedGetMetadata:methods.fileGetMetadata}));
        }
        base();cleanupPrepared=true;return Object.freeze({source:readbacks[0],destination:readbacks[1],deletions:Object.freeze(deletions)});
      }catch{note('CLEANUP_OPTIONS');throw denied();}
    },
    close(){if(closed)return;closed=true;if(pending)note('PENDING_CLOSE');for(const record of streams){record.cancel();if(!record.closed())record.dispose();record.detach();}},
    diagnostic(){return Object.freeze({closed,unsafe,pending,createAttempted,cleanupPrepared,streams:streams.size,
      openStreams:[...streams].filter(row=>!row.closed()).length,failures:Object.freeze([...failures]),
      nativeQualified:false,durabilityQualified:false,transportVerified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
