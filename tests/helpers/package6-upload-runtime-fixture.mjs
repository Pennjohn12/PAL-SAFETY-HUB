import assert from 'node:assert/strict';
import {createUploadFlowFixtureAssembly} from '../../tools/package6-upload-flow-runtime-entry.mjs';
// Shared memory-only Firestore/journal ports. Never import SDKs or use native IO.
export class Stamp{constructor(seconds,nanoseconds){this.seconds=seconds;this.nanoseconds=nanoseconds;}static fromDate(d){const m=d.getTime(),s=Math.floor(m/1000);return new Stamp(s,(m-s*1000)*1000000);}toMillis(){return this.seconds*1000+Math.floor(this.nanoseconds/1000000);}}
export const SERVER={},DELETE={};
export const copy=v=>v instanceof Stamp?new Stamp(v.seconds,v.nanoseconds):Array.isArray(v)?v.map(copy):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,copy(x)])):v;
export const env=()=>({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'});
export function createUploadAssemblyFixture({failSync=false,failClose=false,environment=env(),allowDeletes=false}={}){
  const now=Date.now(),rows=new Map(),versions=new Map(),journal=[],events=[];let staged=[],revision=0,calls=0,reads=0;
  const proto=t=>({seconds:t.seconds,nanos:t.nanoseconds});
  class Db{
    constructor(){this.projectId='pal-safety-hub-staging';this._projectId=this.projectId;this._databaseId='(default)';this._settingsFrozen=true;
      this._settings={projectId:this.projectId,databaseId:'(default)',servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false};}
    doc(path){return {path,id:path.split('/').at(-1),get:async()=>{reads++;return {exists:rows.has(path),data:()=>copy(rows.get(path)),updateTime:copy(versions.get(path))};},
      update:async value=>{staged=[{kind:'update',path,value}];return commit();},delete:async options=>{assert.equal(allowDeletes,true,'Model document deletion was not enabled for this case');assert.deepEqual(options,{lastUpdateTime:versions.get(path)});assert.equal(rows.delete(path),true);versions.delete(path);}};}
    getAll(...refs){return Promise.all(refs.map(r=>r.get()));}
    batch(){const pending=[];return {create:(ref,value)=>pending.push({kind:'create',path:ref.path,value}),commit:()=>{staged=pending;return commit();}};}
    async runTransaction(callback){const pending=[],tx={get:r=>r.get()};for(const kind of ['create','set','update'])tx[kind]=(ref,value,options)=>pending.push({kind,path:ref.path,value,options});
      const result=await callback(tx);staged=pending;await commit();return result;}
    async request(method,request){
      assert.equal(method,'commit');calls++;const stamp=Stamp.fromDate(new Date(now+(++revision))),version=new Stamp(stamp.seconds,stamp.nanoseconds+123),writeResults=[];
      for(const row of staged){
        if(row.kind==='create')assert.equal(rows.has(row.path),false);if(row.kind==='update')assert.equal(rows.has(row.path),true);
        const next=row.kind==='update'||row.options?.merge?copy(rows.get(row.path)??{}):{},transforms=[];
        const resolve=(v,path)=>{if(v===SERVER){transforms.push({fieldPath:path,setToServerValue:'REQUEST_TIME'});return copy(stamp);}if(v instanceof Stamp)return copy(v);if(Array.isArray(v))return v.map((x,i)=>resolve(x,path+'.'+i));if(v&&typeof v==='object')return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,resolve(x,path?path+'.'+k:k)]));return v;};
        for(const [key,value]of Object.entries(row.value)){if(value===DELETE)delete next[key];else next[key]=resolve(value,key);}
        assert.deepEqual(request.writes[writeResults.length].updateTransforms??[],transforms);
        rows.set(row.path,next);versions.set(row.path,copy(version));writeResults.push({updateTime:proto(version),transformResults:transforms.map(()=>({timestampValue:proto(stamp)}))});
      }
      return staged.length?{commitTime:proto(version),writeResults}:{writeResults:[]};
    }
  }
  const db=new Db();
  function commit(){const writes=staged.map(row=>{const transforms=[];function walk(v,p){if(v===SERVER){transforms.push({fieldPath:p,setToServerValue:'REQUEST_TIME'});return;}if(v instanceof Stamp||v===DELETE)return;if(Array.isArray(v))v.forEach((x,i)=>walk(x,p+'.'+i));else if(v&&typeof v==='object')for(const [k,x]of Object.entries(v))walk(x,p?p+'.'+k:k);}
    for(const [k,v]of Object.entries(row.value))walk(v,k);return {update:{name:'projects/'+db.projectId+'/databases/(default)/documents/'+row.path,fields:{}},...(transforms.length?{updateTransforms:transforms}:{})};});
    return db.request('commit',{database:'projects/'+db.projectId+'/databases/(default)',writes});}
  const io={openSync:(file,mode,permissions)=>{events.push('open');assert.equal(mode,'wx');assert.equal(permissions,0o600);return 10;},writeSync:(fd,bytes)=>{assert.equal(fd,10);events.push('write');journal.push(bytes.toString());return bytes.length;},fsyncSync:()=>{events.push('sync');if(failSync)throw Error('private fsync');},closeSync:()=>{events.push('close');if(failClose)throw Error('private close error');}};
  const options={owner:'p6upload-'+'d'.repeat(32),nowMillis:now,Timestamp:Stamp,db,env:environment,fromProto:p=>new Stamp(Number(p.seconds),Number(p.nanos)),io,isServerTimestamp:v=>v===SERVER,isIncrement:()=>false,isDelete:v=>v===DELETE};
  return {db,rows,versions,journal,events,options,calls:()=>calls,reads:()=>reads,create:()=>createUploadFlowFixtureAssembly(options)};
}
