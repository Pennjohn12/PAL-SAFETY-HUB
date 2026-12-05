// UNRUN. Requires one exact separately approved supervised local demo run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {createRequire} from 'node:module';
import {createHash,randomBytes} from 'node:crypto';
import {installFirestoreLoopbackConnectGuard} from '../../tools/package8-firestore-loopback-connect-guard.mjs';
import {installPayrollCommitWitness} from './package6-payroll-commit-witness.mjs';
import {buildPayrollFlowSource,loadPayrollFlowSource} from '../../tools/package6-payroll-flow-source.mjs';
import {requirePayrollRuntimeScope,payrollRuntimeFixture,createPayrollRuntimeLedger,createPayrollOwnershipJournal,runPayrollRuntimeLifecycle,P6_FLOW_PROJECT} from './package6-payroll-runtime-fixture.mjs';
requirePayrollRuntimeScope(process.env); // BEFORE external SDK resolution/import.
const sha=value=>createHash('sha256').update(value).digest('hex');
const raw=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_6_PAYROLL_FLOW_SOURCE_MANIFEST.json',import.meta.url));
const bundle=buildPayrollFlowSource();assert.deepEqual(JSON.parse(raw),bundle.manifest);const source=loadPayrollFlowSource(bundle);
const mark=s=>console.log('P6_FLOW_'+s);
const creationOnly=process.env.PAL_P6_FLOW_MODE==='CREATION_DIAGNOSTIC';
const runtimeRoot='C:/Users/JVPAN/AppData/Local/Temp/'+(creationOnly?'pal-p6-payroll-creation-diagnostic-runtime-r05':'pal-p6-payroll-flow-runtime-r02');
test(creationOnly?'private payroll creation ownership diagnostic':'private payroll crew creation checkout and entitled review form one atomic flow',{timeout:90000},async()=>{
  const guard=installFirestoreLoopbackConnectGuard(net.Socket.prototype);
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',sdk=createRequire(root+'/package.json');
  for(const [spec,pin]of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b','firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98'})){
    const target=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),target);assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(target)),pin);
  }
  // Version-specific internal observation seam: fail before SDK evaluation on
  // drift. Never replace SDK commit logic or infer receipt data from readback.
  assert.equal(fs.realpathSync(createRequire(sdk.resolve('firebase-admin/firestore')).resolve('@google-cloud/firestore')),fs.realpathSync(path.join(root,'node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/index.js')));
  for(const [name,pin]of Object.entries({'index.js':'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096','write-batch.js':'c6334726bbc29afdb8c7649a272bbd9be6af96415f9c1ace97d5d935dd70f8fb','transaction.js':'2dc71b0d751c7fd34d010b1ba43de97034b2f2e889e4420406d1db69c7eed0f3'})){
    const file=fs.realpathSync(path.join(root,'node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src',name)),relative=path.relative(fs.realpathSync(root),file);assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(file)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const f=payrollRuntimeFixture('p6flow-'+randomBytes(16).toString('hex'),{creationOnly}),app=initializeApp({projectId:P6_FLOW_PROJECT},'pal-p6-payroll-flow');let db,ledger,began=false,journalFd;
  await runPayrollRuntimeLifecycle({run:async()=>{
    const persist=line=>{const bytes=Buffer.from(line);assert.equal(fs.writeSync(journalFd,bytes),bytes.length);fs.fsyncSync(journalFd);};
    const onAdmitPath=createPayrollOwnershipJournal(f,{create:line=>{journalFd=fs.openSync(path.join(runtimeRoot,'OWNED_PATHS.ndjson'),'wx',0o600);persist(line);},append:persist});
    db=getFirestore(app);const witness=installPayrollCommitWitness(db,{allowed:p=>Boolean(ledger?.paths().includes(p)),fromProto:p=>Timestamp.fromProto(p)});
    ledger=createPayrollRuntimeLedger({fixture:f,db,witness,isServerTimestamp:v=>v instanceof FieldValue&&v.isEqual(FieldValue.serverTimestamp()),isIncrement:v=>v instanceof FieldValue&&v.isEqual(FieldValue.increment(1)),
      isTimestamp:v=>v instanceof Timestamp,readTimestamp:v=>({seconds:v.seconds,nanoseconds:v.nanoseconds}),earliestMillis:Date.now()-2000,onAdmitPath});
    const options={db:ledger.capture,authApi:{getUser:async uid=>{assert.ok(f.users.has(uid));return structuredClone(f.users.get(uid));}},now:()=>1000,readActivationMode:()=> 'enabled',serverTimestamp:()=>FieldValue.serverTimestamp(),increment:()=>FieldValue.increment(1),timestampFromMillis:ms=>Timestamp.fromMillis(ms)};
    const flow=()=>source.createSensitivePayrollFlow(options),request=(uid,data)=>({auth:structuredClone(f.auths.get(uid)||f.reviewAuth),data:structuredClone(data)});
    const reject=promise=>assert.rejects(promise,{code:'permission-denied'});mark('GUARD_PASS');
    began=true;await ledger.seed();mark('SEEDED');
    for(const uid of ['crew-office','crew-admin','crew-employee'])await reject(flow().createPayrollCrewSessionV1(request(uid,f.create.data)));
    const project='projects/project-1',projectRow=f.seed.get(project);await ledger.changeSeed(project,{...projectRow,foremanUids:[],foremanEmails:['foreman@example.invalid']});
    await reject(flow().createPayrollCrewSessionV1(f.create));await ledger.changeSeed(project,projectRow);
    const disabled=source.createSensitivePayrollFlow({...options,readActivationMode:()=> 'disabled'});await reject(disabled.createPayrollCrewSessionV1(f.create));mark('DENIALS_PASS');
    ledger.interrupt(3);await reject(flow().createPayrollCrewSessionV1(f.create));ledger.interrupt(0);
    const beforeCreation=ledger.writes();const created=await flow().createPayrollCrewSessionV1(f.create);assert.deepEqual(created,{status:'crew-created',token:f.token,payrollId:f.payrollId});assert.equal(ledger.writes()-beforeCreation,4); // A zero-write/replay result cannot qualify first creation.
    const creationAssociation=ledger.observerDiagnostic().association;assert.equal(creationAssociation.requestWrites,4);mark('CREATION_PASS');
    const count=ledger.writes();assert.deepEqual(await flow().createPayrollCrewSessionV1(f.create),created);assert.equal(ledger.writes(),count);
    const replayAssociation=ledger.observerDiagnostic().association;assert.equal(replayAssociation.requestWrites,0);assert.ok(replayAssociation.scope>creationAssociation.scope);assert.ok(replayAssociation.request>creationAssociation.request);assert.equal(replayAssociation.transaction,true);
    if(creationOnly)mark('CREATION_REPLAY_PASS');
    if(creationOnly){assert.equal(ledger.paths().length,15);assert.equal(ledger.scopeDenials(),0);assert.equal(guard.blocked(),0);await ledger.validate();mark('DIAGNOSTIC_PASS');return;}
    await assert.rejects((async()=>{await flow().submitDailyAccess({data:f.payload});throw Error('P6_SYNTHETIC_LOST_ACK');})(),{message:'P6_SYNTHETIC_LOST_ACK'});mark('SUBMIT_PASS');
    const submitted=ledger.writes();assert.deepEqual(await flow().submitDailyAccess({data:f.payload}),{confirmation:f.confirmation,status:'saved'});assert.equal(ledger.writes(),submitted);mark('REPLAY_PASS');
    ledger.interrupt(4);await reject(flow().recordPayrollCheckoutV1(request('crew-foreman',f.checkout)));ledger.interrupt(0);
    await assert.rejects((async()=>{await flow().recordPayrollCheckoutV1(request('crew-foreman',f.checkout));throw Error('P6_SYNTHETIC_LOST_ACK');})(),{message:'P6_SYNTHETIC_LOST_ACK'});
    const checked=ledger.writes();assert.deepEqual(await flow().recordPayrollCheckoutV1(request('crew-foreman',f.checkout)),{status:'checkout-recorded',version:1});assert.equal(ledger.writes(),checked);mark('CHECKOUT_PASS');
    for(const [uid,body,version]of [['crew-office',f.office,2],['crew-admin',f.admin,3]]){
      const p='sensitiveCrewWriteGrants/'+uid,original=f.seed.get(p);await ledger.changeSeed(p,{...original,enabled:true});
      assert.deepEqual(await flow().recordPayrollCheckoutV1(request(uid,body)),{status:'checkout-recorded',version});
      await ledger.changeSeed(p,original);await reject(flow().recordPayrollCheckoutV1(request(uid,body)));
    }mark('CORRECTIONS_PASS');
    const approved=await flow().getSensitivePayrollReviewV1({auth:f.reviewAuth,data:f.reviewData});assert.equal(approved.record.documentData.rows.length,1);assert.equal(approved.record.documentData.rows[0].ssnLast4,'0000');assert.equal(approved.record.documentData.rows[0].totalHours,'10.00');
    for(const uid of ['crew-office','crew-foreman'])await reject(flow().getSensitivePayrollReviewV1(request(uid,f.reviewData)));
    assert.equal((await flow().getSensitivePayrollReviewV1(request('crew-admin',f.reviewData))).status,'payroll-review-ready');mark('REVIEW_PASS');
    f.users.get('crew-foreman').disabled=true;await reject(flow().recordPayrollCheckoutV1(request('crew-foreman',f.checkout)));f.users.get('crew-foreman').disabled=false;
    const reviewer=f.users.get(f.reviewAuth.uid);reviewer.disabled=true;await reject(flow().getSensitivePayrollReviewV1({auth:f.reviewAuth,data:f.reviewData}));reviewer.disabled=false;mark('REVOCATION_PASS');
    const receipt=(await db.doc('dailyAccessSessions/'+f.token+'/submissions/'+f.confirmation).get()).data();assert.doesNotMatch(JSON.stringify(receipt),/last4Ssn|ssnLast4|bankAccount|routingNumber/);assert.equal(receipt.totalHours,'10.00');
    assert.equal(ledger.paths().length,28);assert.equal(ledger.scopeDenials(),0);assert.equal(guard.blocked(),0);await ledger.validate();mark('MATRIX_PASS');
  },cleanup:async()=>{if(began){await ledger.cleanup();mark('FIXTURE_CLEANUP_PASS');}},
    terminate:async()=>{if(db)await db.terminate();},deleteApp:async()=>{try{await deleteApp(app);}finally{if(journalFd!==undefined)fs.closeSync(journalFd);}},diagnostic:()=>ledger?.diagnostic(),nativeDiagnostic:()=>ledger?.nativeDiagnostic(),observerDiagnostic:()=>ledger?.observerDiagnostic(),witnessDiagnostic:()=>ledger?.witnessDiagnostic()??[],blocked:guard.blocked});mark('CLOSED_PASS');
});
