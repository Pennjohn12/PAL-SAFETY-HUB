// Inactive source preparation. This neither imports an SDK nor writes records.
// It adapts the reviewed strict content/Timestamp/version binder, not a new DB.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const PIN = 'e43a1ca4c3c6bf3b76c032daf7d0c759f588d0e01c5ef5e56b734cdecf1a8525';
const deny = () => {throw Error('P6_DOCUMENT_LEDGER_SOURCE_DENIED');};
const once = (text, before, after) => {
  if (text.split(before).length !== 2) return deny();
  return text.replace(before, () => after);
};

export function buildDocumentFlowLedgerAdaptationSource(read = () => fs.readFileSync(new URL('../tests/security-emulator/package6-payroll-runtime-fixture.mjs', import.meta.url))) {
  const bytes = read();
  if (!Buffer.isBuffer(bytes) || bytes.length !== 16919 || createHash('sha256').update(bytes).digest('hex') !== PIN) return deny();
  const base = bytes.toString('utf8').replace(/\r\n/g, '\n');
  const from = '  function canonical(value){', until = '  const capture={doc:ref,';
  if (base.split(from).length !== 2 || base.split(until).length !== 2) return deny();
  let binder = from + base.split(from)[1].split(until)[0];
  binder = once(binder, 'for(const [i,{kind,path,value}]of staged.entries())', 'for(const [i,{kind,path,value,merge}]of staged.entries())');
  binder = once(binder, "const previous=baseline.get(path),expected=kind==='update'?{...previous,...value}:value;",
    "const previous=baseline.get(path),expected=planUploadFlowExpectedRecord({previous,kind,value,merge},{isDelete,isServerTimestamp,isTimestamp});");
  binder = once(binder, 'const data=canonical(snap.data());', 'const actual=copyValue(snap.data(),false),data=canonical(actual);');
  binder = once(binder, "if(kind==='update'&&!Object.hasOwn(value,k))", "if((kind==='update'||merge)&&!Object.hasOwn(value,k))");
  binder = once(binder, 'resolve(v,snap.data()[k],previous?.[k],transforms,k)', 'resolve(v,actual[k],previous?.[k],transforms,k)');
  binder = once(binder, "check='UPDATE_TIME_TYPE';const version=stamp(snap.updateTime);", "check='UPDATE_TIME_TYPE';const observedVersion=copyValue(snap.updateTime),version=stamp(observedVersion);");
  binder = once(binder, 'pending.set(path,{data:out,time:snap.updateTime});', 'pending.set(path,{data:out,time:observedVersion});');
  binder = once(binder, 'for(const [p,r]of pending){baseline.set(p,r.data);versions.set(p,r.time);}',
    'if(unsafe||closed)return fail();for(const [p,r]of pending){baseline.set(p,r.data);versions.set(p,r.time);}');

  const source = `import assert from 'node:assert/strict';
import {isDeepStrictEqual,types} from 'node:util';
import {requireDocumentFlowJourneyPlan,exactDocumentFlowRecord} from './package6-document-flow-runtime-plan.mjs';
import {planUploadFlowExpectedRecord} from './package6-upload-flow-runtime-plan.mjs';
// Capture intended SDK values BEFORE dispatch, then bind the associated witnessed
// receipt and exact readback. The native host must wire these two phases to the
// existing exclusive commit witness and prewrite journal. A digest, return value
// or arbitrary readback is NOT a receipt. No native host is bound by this file.
// One separate intake seed is tracked; actor setup/denials/objects are excluded.
export function createDocumentFlowRuntimeLedger({plan,db,isServerTimestamp:serverPort,isTimestamp:timePort,readTimestamp:readTimePort,isDelete:deletePort,earliestMillis}) {
  requireDocumentFlowJourneyPlan(plan);
  assert.equal(db.projectId,plan.project);
  assert.equal(typeof db.doc,'function');
  assert.ok([serverPort,timePort,readTimePort,deletePort].every(fn=>typeof fn==='function'));
  assert.ok(Number.isSafeInteger(earliestMillis)&&earliestMillis>=0);
  const allowed=new Set(),baseline=new Map(),versions=new Map(),audits=new Set();
  const privateTimes=new WeakMap(),privateServer=new WeakSet(),privateDelete=new WeakSet();
  const isTimestamp=value=>privateTimes.has(value)||timePort(value);
  const readTimestamp=value=>privateTimes.get(value)??readTimePort(value);
  const isServerTimestamp=value=>privateServer.has(value)||serverPort(value);
  const isDelete=value=>privateDelete.has(value)||deletePort(value);
  const isIncrement=()=>false; // Canonical flow never permits increments.
  let writes=0,applicationWrites=0,seedWrites=0,operations=0,seeded=false,seedStarted=false;
  let grantPath=null,approvalPath=null,pending=null,busy=false,unsafe=false,closed=false;
  let lastCommitTime=null;
  let firstBindFailure=null,check='CONTENT',slot=-1;
  function fail(){unsafe=true;throw Error('P6_DOCUMENT_LEDGER_DENIED');}
  function current(){if(unsafe||closed||busy||pending!==null)return fail();}
  function exact(value,keys){if(types.isProxy(value))return fail();return exactDocumentFlowRecord(value,keys);}
  function array(value,max){
    if(types.isProxy(value)||!Array.isArray(value)||Object.getPrototypeOf(value)!==Array.prototype)return fail();
    const length=Object.getOwnPropertyDescriptor(value,'length')?.value;
    if(!Number.isInteger(length)||length>max||Reflect.ownKeys(value).length!==length+1)return fail();
    return Array.from({length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(value,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return d.value;});
  }
  // Snapshot values and sentinels before yielding, without input getters,
  // iterators, toJSON or prototypes. Native Timestamp identity is qualified by
  // the supplied port, then its exact seconds/nanoseconds are captured privately.
  function copyValue(input,allowSentinels=true){
    let nodes=0,characters=0;const stack=new Set();
    function visit(value,depth){
      if(++nodes>8192||depth>32)return fail();
      if(value===null||typeof value==='boolean')return value;
      if(typeof value==='string'){characters+=value.length;if(value.length>32768||characters>524288)return fail();return value;}
      if(typeof value==='number'){if(!Number.isFinite(value))return fail();return value;}
      if(!value||typeof value!=='object'||types.isProxy(value)||stack.has(value))return fail();
      if(isTimestamp(value)){
        const raw=exact(readTimestamp(value),['seconds','nanoseconds']);
        if(!Number.isSafeInteger(raw.seconds)||!Number.isInteger(raw.nanoseconds)||raw.nanoseconds<0||raw.nanoseconds>=1000000000)return fail();
        const result=Object.freeze({});privateTimes.set(result,Object.freeze(raw));return result;
      }
      if(isServerTimestamp(value)||isDelete(value)){
        if(!allowSentinels)return fail();
        const result=Object.freeze({});(isServerTimestamp(value)?privateServer:privateDelete).add(result);return result;
      }
      stack.add(value);
      try{
        if(Array.isArray(value))return Object.freeze(array(value,8192).map(row=>visit(row,depth+1)));
        if(![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail();
        const out={};for(const key of Reflect.ownKeys(value)){
          if(typeof key!=='string'||key.length>1024||['__proto__','constructor','prototype','$p6Time'].includes(key))return fail();
          const d=Object.getOwnPropertyDescriptor(value,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
          out[key]=visit(d.value,depth+1);
        }return Object.freeze(out);
      }finally{stack.delete(value);}
    }return visit(input,0);
  }
${binder}
  function admission(staged,seed){
    let proposedGrant=grantPath,proposedApproval=approvalPath;
    const proposedAudits=new Set(audits),paths=new Set(allowed);
    for(const {path,kind,value,merge} of staged){
      if(typeof path!=='string'||path.length>1024)return fail();
      if(seed){if(path!==plan.intakePath||kind!=='create'||merge)return fail();}
      else if([plan.intakePath,plan.vaultPath,'sensitiveVaultAuditState/head'].includes(path)){}
      else if(/^publicIntakeUploadAuthorizations\\/[A-Za-z0-9_-]{1,180}$/.test(path)){
        if(proposedGrant!==null&&proposedGrant!==path)return fail();
        if(!allowed.has(path)&&kind!=='create')return fail();proposedGrant=path;
      }else if(/^sensitiveDownloadApprovals\\/[A-Za-z0-9_-]{1,180}$/.test(path)){
        if(proposedApproval!==null&&proposedApproval!==path)return fail();
        if(!allowed.has(path)&&kind!=='create')return fail();proposedApproval=path;
      }else if(/^sensitiveVaultAuditEvents\\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(path)){
        if(audits.has(path)||kind!=='create')return fail();proposedAudits.add(path);
      }else return fail();
      planUploadFlowExpectedRecord({previous:baseline.get(path)??null,kind,value,merge},{isDelete,isServerTimestamp,isTimestamp});
      paths.add(path);
    }
    if(paths.size>plan.maxApplicationDocumentPaths||proposedAudits.size>plan.maxWrittenAuditPaths)return fail();
    if(unsafe||closed)return fail(); // Injected classifiers cannot admit paths after reentry.
    grantPath=proposedGrant;approvalPath=proposedApproval;
    for(const path of proposedAudits)audits.add(path);
    for(const path of paths)if(!allowed.has(path)){allowed.add(path);baseline.set(path,null);}
  }
  function begin(input){
    try{
      current();busy=true;const {kind,writes:inputWrites}=exact(input,['kind','writes']);
      const seed=kind==='INTAKE_SEED';if(!seed&&kind!=='JOURNEY')return fail();
      if(seed?(seedStarted||seeded):!seeded)return fail();
      const rows=array(inputWrites,seed?1:plan.maxJourneyWritesPerCommit);if(!rows.length)return fail();
      const staged=rows.map(row=>{const item=exact(row,['kind','path','value','merge']);return Object.freeze({...item,value:copyValue(item.value)});});
      if(new Set(staged.map(row=>row.path)).size!==staged.length)return fail();
      if(!seed&&applicationWrites+staged.length>plan.maxApplicationWrites)return fail();
      if(unsafe||closed)return fail();
      admission(staged,seed);
      if(unsafe||closed)return fail(); // A successful return must remain safe to dispatch.
      if(seed)seedStarted=true;
      const token=Object.freeze({});pending={token,staged,seed};return token;
    }catch(error){unsafe=true;throw error;}finally{busy=false;}
  }
  async function observe(token,inputReceipt){
    try{
      if(unsafe||closed||busy||!pending||pending.token!==token)return fail();
      busy=true;const receipt=copyValue(inputReceipt,false);
      exact(receipt,['commitTime','writes']);array(receipt.writes,3);
      // Serial canonical operations must supply a fresh commit time. Document
      // updateTime may stay unchanged for a no-op, but replaying an old receipt
      // cannot settle a later intent. The native host must ALSO retain the exact
      // request/response association from the existing commit witness.
      const commitTime=stamp(receipt.commitTime);
      if(lastCommitTime&&compare(commitTime,lastCommitTime)<=0)return fail();
      for(const row of receipt.writes){exact(row,['path','updateTime','transforms']);for(const transform of array(row.transforms,128)){
        exact(transform,['field','kind','value']);if(transform.kind!=='serverTime')return fail();
      }}
      await bind(pending.staged,receipt);
      if(unsafe||closed)return fail();
      if(pending.seed){seedWrites+=pending.staged.length;seeded=true;}else{applicationWrites+=pending.staged.length;operations++;}
      lastCommitTime=commitTime;
      pending=null;
    }catch(error){unsafe=true;throw error;}finally{busy=false;}
  }
  return Object.freeze({begin,observe,
    fail,
    async validate(){
      try{
        current();if(!seeded)return fail();busy=true;
        for(const path of allowed){
          const snapshot=await db.doc(path).get();
          assert.deepEqual(snapshot.exists?canonical(copyValue(snapshot.data(),false)):null,baseline.get(path));
          if(snapshot.exists)assert.deepEqual(stamp(copyValue(snapshot.updateTime)),stamp(versions.get(path)));
          if(unsafe||closed)return fail();
        }
      }catch(error){unsafe=true;throw error;}finally{busy=false;}
    },
    close(){closed=true;if(pending||busy)return fail();},
    diagnostic(){return Object.freeze({seeded,seedWrites,applicationWrites,operations,trackedPaths:allowed.size,auditPaths:audits.size,
      pending:pending?1:0,busy,unsafe,closed,firstBindFailure,
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});}
  });
}
`;
  new vm.Script(source.replace(/^import .*;\n/gm, '').replace(/^export /gm, ''));
  return Object.freeze({source,manifest:Object.freeze({baseSha256:PIN,sha256:createHash('sha256').update(source).digest('hex'),
    bundleSha256:'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7',
    maxDocumentPaths:13,maxApplicationWrites:31,maxCommitWrites:3,maxAuditPaths:8,separateIntakeSeedWrites:1,
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,
    remaining:'NATIVE_HOST_CAPTURE_WITNESS_JOURNAL_ASSOCIATION_ISOLATION_OBJECTS_AND_CLOSURE_UNQUALIFIED'})});
}
