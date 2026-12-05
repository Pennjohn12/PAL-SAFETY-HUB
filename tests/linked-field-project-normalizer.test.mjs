import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {normalizeLinkedFieldProject: normalize}=require('../functions/linked-field-project-normalizer');
const valid=()=>({status:'active',memberUids:['employee-1'],foremanUids:['foreman-1']});
const denied=row=>assert.throws(()=>normalize(row,'project-1'),/^Error: LINKED_FIELD_PROJECT_DENIED$/);

test('strict project normalization copies exact UID evidence and does not default legacy status',()=>{
  const row=valid(), result=normalize(row,'project-1');
  assert.deepEqual(result,{id:'project-1',active:true,memberUids:['employee-1'],foremanUids:['foreman-1']});
  row.memberUids.push('later');assert.deepEqual(result.memberUids,['employee-1']);
  assert.ok(Object.isFrozen(result));assert.ok(Object.isFrozen(result.memberUids));assert.ok(Object.isFrozen(result.foremanUids));
  assert.deepEqual(normalize({...valid(),id:'project-1',archived:false,deleted:false},'project-1'),result);
  assert.deepEqual(normalize({...valid(),memberUids:[],foremanUids:[]},'project-1').memberUids,[]);
  for(const status of [undefined,null,'','Active','active\n','inactive','complete','archived',true,{},'unknown']) denied({...valid(),status});
  const missing=valid();delete missing.status;denied(missing);
  for(const flag of ['archived','deleted']) for(const value of [true,null,undefined,'false',0,{}]) denied({...valid(),[flag]:value});
  denied({...valid(),id:'different'});
  for(const id of ['',null,'project/1','project-1\n']) assert.throws(()=>normalize(valid(),id),/LINKED_FIELD_PROJECT_DENIED/);
});

test('strict project normalization rejects malformed membership and never derives it from legacy authority',()=>{
  for(const field of ['memberUids','foremanUids']){
    for(const value of [undefined,null,'employee-1',['employee-1','employee-1'],['bad/email'],['uid\n'],Array(1),Array.from({length:501},(_,i)=>'uid-'+i)]) denied({...valid(),[field]:value});
    const missing=valid();delete missing[field];denied({...missing,memberEmails:['employee@example.invalid'],foremanEmails:['foreman@example.invalid'],createdBy:'employee-1',assignedProjectIds:['project-1']});
    const hidden=['employee-1'];Object.defineProperty(hidden,'extra',{value:true});denied({...valid(),[field]:hidden});
  }
  const result=normalize({...valid(),memberUids:[],foremanUids:[],memberEmails:['employee@example.invalid'],foremen:['employee-1'],createdBy:'employee-1'},'project-1');
  assert.deepEqual(result.memberUids,[]);assert.deepEqual(result.foremanUids,[]);
  assert.equal(normalize({...valid(),memberUids:Array.from({length:500},(_,i)=>'uid-'+i)},'project-1').memberUids.length,500);
});

test('strict project normalization does not execute identity/status accessors or wire production entrypoints',()=>{
  let calls=0;
  for(const key of ['status','id','archived','deleted','memberUids','foremanUids']){
    const row=valid();Object.defineProperty(row,key,{enumerable:true,get(){calls++;return 'active';}});denied(row);
  }
  const array=['employee-1'];Object.defineProperty(array,'0',{enumerable:true,get(){calls++;return 'employee-1';}});denied({...valid(),memberUids:array});
  denied(Object.assign(Object.create({status:'active'}),valid()));assert.equal(calls,0);
  const source=fs.readFileSync(new URL('../functions/linked-field-project-normalizer.js',import.meta.url),'utf8');
  assert.doesNotMatch(source,/firebase-admin|runTransaction|console\.|fetch\(|\.set\(|\.update\(|\.create\(/);
  for(const path of ['../functions/index.js','../functions-employee-link/index.js','../functions/linked-field-production-read-binding.js']){
    assert.doesNotMatch(fs.readFileSync(new URL(path,import.meta.url),'utf8'),/require\(['"]\.\/linked-field-project-normalizer['"]\)/);
  }
});
