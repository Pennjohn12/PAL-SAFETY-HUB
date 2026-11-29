// Shared synthetic transaction ports, not Firestore/SDK emulation or evidence.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionTransaction:create}=require('../../functions/linked-field-submission-transaction');
const {snapshotLinkedFieldAuth:authHash,snapshotLinkedFieldEmployee:employeeHash}=require('../../functions/linked-field-snapshot-providers');
const copy=structuredClone;
export function fixture(){
  const auth={uid:'auth-1',email:'employee@example.invalid',emailVerified:true,disabled:false};
  const employee={id:'employee-1',emailCanonical:auth.email,identityVersion:1};
  const link={authUid:auth.uid,authEmailCanonical:auth.email,employeeId:employee.id,intakeId:'',state:'active',version:2,
    authSnapshotHash:authHash(auth),employeeSnapshotHash:employeeHash(employee),creatorUid:'office-1',approvingUid:'admin-2',lockVersion:2};
  const claim=Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(k=>[k,link[k]]));
  const docs=new Map([['users/auth-1',{uid:auth.uid,email:auth.email,accountState:'active',disabled:false}],
    ['employeeIdentityLinks/auth-1',link],['employeeIdentityClaims/employee-1',claim],['employees/employee-1',employee],
    ['projects/project-1',{status:'active',memberUids:[auth.uid],foremanUids:[]}]]);
  let revision=0,attempts=0,authReads=0,commits=0,failCreate=0,beforeCommit;
  const db={doc:path=>({path}),collection:name=>({where:(field,operator,value)=>({limit:cap=>({name,field,operator,value,cap})})}),
    runTransaction:async(callback,options)=>{
      assert.deepEqual(options,{maxAttempts:3});
      for(let attempt=0;attempt<3;attempt++){
        attempts++;const version=revision,staged=[];let writeStarted=false;
        const tx={get:async ref=>{
          assert.equal(writeStarted,false,'all authorization/receipt reads precede writes');
          if(ref.path) return {exists:docs.has(ref.path),data:()=>copy(docs.get(ref.path))};
          assert.equal(ref.operator,'==');assert.equal(ref.cap,2);
          return {size:[...docs].filter(([p,r])=>p.startsWith(ref.name+'/')&&r[ref.field]===ref.value).slice(0,2).length};
        },create:(ref,data)=>{writeStarted=true;staged.push([ref.path,data]);if(failCreate===staged.length)throw new Error('private backend token path email');}};
        const result=await callback(tx);
        if(beforeCommit){const hook=beforeCommit;beforeCommit=undefined;hook();}
        if(version!==revision)continue;
        if(staged.some(([p])=>docs.has(p)))throw new Error('ALREADY_EXISTS');
        for(const [path,data] of staged){const row=copy(data);row.createdAt={seconds:100,nanoseconds:revision};docs.set(path,row);}
        if(staged.length){revision++;commits++;}return result;
      }throw new Error('retry bound');
    }};
  const options={db,authApi:{getUser:async uid=>{assert.equal(uid,auth.uid);authReads++;return copy(auth);}},
    serverTimestamp:()=>({serverSentinel:true}),readTimestamp:value=>{
      assert.deepEqual(Object.keys(value).sort(),['nanoseconds','seconds']);return copy(value);
    }};
  const body={projectId:'project-1',formType:'harness-checklist',boundedFormPayload:{manufacturer_name:'Synthetic'},
    correlationId:'correlation-123',idempotencyKey:'idempotency-123'};
  const policy=()=>({policyVersion:'fixture-policy-v1',complete:true,hasDefects:false});
  const targetRows=()=>[...docs].filter(([p])=>p.startsWith('employeeFieldSubmission')||p.includes('/fieldForms/'));
  return {auth,docs,options,body,policy,targetRows,make:reviewInspection=>create({...options,reviewInspection}),
    counts:()=>({attempts,authReads,commits}),failAt:n=>{failCreate=n;},
    onCommit:hook=>{beforeCommit=()=>{hook();revision++;};}};
}
