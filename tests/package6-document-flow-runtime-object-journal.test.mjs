// Only memory IO. These journal records grant no native creation or cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import {prepareDocumentFlowJourneyPlan,prepareDocumentFlowRuntimePlan} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJourneyJournal,createDocumentFlowJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
const requestSha256='a'.repeat(64),responseSha256='b'.repeat(64),authorizationId='dynamic-grant-01';
const settings={owner:'p6document-'+'9'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'};
function fixture({failFlush,onFlush,foundation=false}={}){
  const plan=foundation?prepareDocumentFlowRuntimePlan(settings):prepareDocumentFlowJourneyPlan(settings),lines=[],events=[];
  let flushes=0,closes=0;
  const journal=(foundation?createDocumentFlowJournal:createDocumentFlowJourneyJournal)(plan,{
    openSync(path,flags,mode){assert.equal(path,plan.journalFile);assert.equal(flags,'wx');assert.equal(mode,0o600);return 7;},
    writeSync(fd,bytes){assert.equal(fd,7);lines.push(bytes.toString());events.push('write');return bytes.length;},
    fsyncSync(){events.push('fsync');if(++flushes===failFlush)throw Error('PRIVATE_FSYNC');onFlush?.();},closeSync(){closes++;}
  });
  function grant(){const token=journal.before({kind:'JOURNEY_WRITE',paths:['publicIntakeUploadAuthorizations/'+authorizationId,plan.intakePath],requestSha256});journal.after(token,responseSha256);}
  function begin(kind,extra={}){const token=journal.beforeObject({kind,authorizationId,requestSha256,sourceGeneration:['SOURCE_METADATA','SCAN_COPY'].includes(kind)?'100':null,sourceMetageneration:kind==='SOURCE_METADATA'?'1':kind==='SCAN_COPY'?'2':null,...extra});assert.equal(events.at(-1),'fsync');return token;}
  function observe(token,generation=null,metageneration=null){journal.afterObject(token,{responseSha256,generation,metageneration});}
  return {plan,journal,lines,events,grant,begin,observe,closes:()=>closes};
}
test('same journal scopes four ordered events to two current dynamic object paths without document credit',()=>{
  const x=fixture();x.grant();x.observe(x.begin('SESSION_POST'));x.observe(x.begin('SOURCE_PUT'),'100','1');
  x.observe(x.begin('SOURCE_METADATA'),'100','2');x.observe(x.begin('SCAN_COPY'),'200','1');
  const rows=x.lines.map(JSON.parse),objectRows=rows.filter(r=>r.kind?.startsWith('PLANNED_OBJECT_'));
  assert.equal(objectRows.length,4);assert.equal(new Set(objectRows.map(r=>r.bucket+'/'+r.path)).size,2);
  assert.equal(objectRows.at(-1).path,'initial-scans/'+authorizationId+'/synthetic-document.pdf');
  assert.equal(x.journal.diagnostic().plannedWrites,2);assert.equal(x.journal.diagnostic().plannedDocumentPaths,2);
  assert.equal(x.journal.diagnostic().plannedObjectEvents,4);assert.equal(x.journal.diagnostic().observedObjectEvents,4);
  assert.equal(x.journal.diagnostic().pending,0);assert.equal(x.lines.length,11);assert.equal(x.plan.maxJournalLines,64);
  assert.equal(x.journal.diagnostic().ownershipCredit,false);assert.equal(x.journal.diagnostic().cleanupReady,false);
  x.journal.close();assert.equal(x.closes(),1);
});
test('session reply is never accepted as object creation or version evidence',()=>{
  const x=fixture();x.grant();const token=x.begin('SESSION_POST');assert.throws(()=>x.observe(token,'100','1'));
  assert.equal(x.journal.diagnostic().observedObjectEvents,0);assert.equal(x.journal.diagnostic().pending,1);
});

test('same journal exposes only its immutable observed session digest association without extra IO',()=>{
  const x=fixture();x.grant();x.observe(x.begin('SESSION_POST'));
  const lineCount=x.lines.length,association=x.journal.sessionAssociation();
  assert.deepEqual(association,{requestSha256,responseSha256});assert.equal(Object.isFrozen(association),true);
  assert.equal(x.journal.sessionAssociation(),association);assert.equal(x.lines.length,lineCount);
  assert.equal(x.journal.diagnostic().observedObjectEvents,1);assert.equal(x.journal.diagnostic().ownershipCredit,false);
  x.journal.close();assert.throws(()=>x.journal.sessionAssociation());
});

test('unobserved failed-fsync and foundation sessions never expose association',()=>{
  for(const mode of ['unobserved','pending','failed-response','foundation']){
    const x=fixture({foundation:mode==='foundation',failFlush:mode==='failed-response'?5:undefined});
    if(mode!=='foundation')x.grant();
    if(['pending','failed-response'].includes(mode)){const token=x.begin('SESSION_POST');if(mode==='failed-response')assert.throws(()=>x.observe(token));}
    assert.throws(()=>x.journal.sessionAssociation());assert.equal(x.journal.diagnostic().unsafe,true);
  }
});
test('unknown grant, stage reorder, duplicate or foundation object admission fail closed',()=>{
  const unbound=fixture();assert.throws(()=>unbound.begin('SESSION_POST'));
  const foreign=fixture();foreign.grant();assert.throws(()=>foreign.begin('SESSION_POST',{authorizationId:'foreign-grant-01'}));
  const reordered=fixture();reordered.grant();assert.throws(()=>reordered.begin('SOURCE_PUT'));
  const duplicate=fixture();duplicate.grant();duplicate.observe(duplicate.begin('SESSION_POST'));assert.throws(()=>duplicate.begin('SESSION_POST'));
  const foundation=fixture({foundation:true});assert.throws(()=>foundation.begin('SESSION_POST'));
});
test('document and object response tokens cannot be substituted or settled twice',()=>{
  for(const kind of ['document-after-object','object-after-document','double']){
    const x=fixture();x.grant();
    if(kind==='object-after-document'){
      const token=x.journal.before({kind:'JOURNEY_WRITE',paths:[x.plan.intakePath],requestSha256});assert.throws(()=>x.observe(token));
    }else{const token=x.begin('SESSION_POST');if(kind==='double'){x.observe(token);assert.throws(()=>x.observe(token));}else assert.throws(()=>x.journal.after(token,responseSha256));}
    assert.equal(x.journal.diagnostic().unsafe,true);
  }
});
test('changed source generation, nonadvancing metadata or malformed versions remain pending',()=>{
  for(const [generation,metageneration]of [['101','2'],['100','1'],['100','0'],['0100','2'],[100,'2']]){
    const x=fixture();x.grant();x.observe(x.begin('SESSION_POST'));x.observe(x.begin('SOURCE_PUT'),'100','1');
    assert.throws(()=>x.observe(x.begin('SOURCE_METADATA'),generation,metageneration));assert.equal(x.journal.diagnostic().pending,1);
    assert.equal(x.journal.diagnostic().observedObjectEvents,2);
  }
});
test('before-object fsync failure never returns a dispatch token or permits retry',()=>{
  const x=fixture({failFlush:4});x.grant();assert.throws(()=>x.begin('SESSION_POST'));
  assert.equal(x.journal.diagnostic().plannedObjectEvents,0);assert.equal(x.journal.diagnostic().unsafe,true);
  assert.throws(()=>x.begin('SESSION_POST'));assert.doesNotMatch(JSON.stringify(x.journal.diagnostic()),/PRIVATE/);
});
test('raw private fields, accessors and proxy inputs are not journal schemas',()=>{
  for(const mode of ['private','getter','proxy']){
    const x=fixture();x.grant();let touched=0,input={kind:'SESSION_POST',authorizationId,requestSha256,sourceGeneration:null,sourceMetageneration:null};
    if(mode==='private')input.url='PRIVATE_URL';
    if(mode==='getter')Object.defineProperty(input,'kind',{enumerable:true,get(){touched++;return 'SESSION_POST';}});
    if(mode==='proxy')input=new Proxy(input,{ownKeys(){touched++;throw Error();}});
    assert.throws(()=>x.journal.beforeObject(input));assert.equal(touched,0);assert.equal(x.lines.join('').includes('PRIVATE_URL'),false);
  }
});
test('close during object fsync poisons admission and closes descriptor only once',()=>{
  let x,attack=false;x=fixture({onFlush(){if(attack)try{x.journal.close();}catch{}}});x.grant();attack=true;
  assert.throws(()=>x.begin('SESSION_POST'));assert.equal(x.journal.diagnostic().plannedObjectEvents,0);
  assert.equal(x.journal.diagnostic().unsafe,true);assert.equal(x.closes(),1);
});
test('uncertain object response remains pending on close with no cleanup authority',()=>{
  const x=fixture();x.grant();x.begin('SESSION_POST');assert.throws(()=>x.journal.close());
  assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.closes(),1);assert.equal(typeof x.journal.cleanup,'undefined');
});

test('metadata/copy prewrite versions must match prior observed source before dispatch',()=>{
  for(const change of [{sourceGeneration:'999'},{sourceMetageneration:'999'}]){
    const x=fixture();x.grant();x.observe(x.begin('SESSION_POST'));x.observe(x.begin('SOURCE_PUT'),'100','1');
    assert.throws(()=>x.begin('SOURCE_METADATA',change));assert.equal(x.journal.diagnostic().plannedObjectEvents,2);
    assert.equal(x.journal.diagnostic().pending,0);
  }
});
