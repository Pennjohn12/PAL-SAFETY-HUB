// Prepared native-DOM fixture. Actual client modules and captured SDK namespace
// imports; Auth/RPC/database are SYNTHETIC. No Firebase app or Auth initialization.
import * as sdkApp from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-app.js';
import * as sdkAuth from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-auth.js';
import * as sdkStore from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-firestore.js';
import * as sdkFunctions from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-functions.js';
import * as sdkStorage from 'https://www.gstatic.com/firebasejs/10.12.0/firebase-storage.js';
import {createLinkedFieldHistoryPage,PAL_LINKED_FIELD_HISTORY_MODE} from '../../assets/js/linked-field-history-page.js';
import {createLinkedFieldInspectionSubmissionPage,isLinkedInspection,PAL_LINKED_INSPECTION_SUBMISSION_MODE} from '../../assets/js/linked-field-inspection-submission-page.js';
import {createFixtureSubmit} from 'pal-fixture/inline-submit';
const check=value=>{if(!value)throw Error('NATIVE_BROWSER_FIXTURE_DENIED');};
const copy=structuredClone;
async function digest(value){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(value)));return [...new Uint8Array(b)].map(n=>n.toString(16).padStart(2,'0')).join('');}
const wait=()=>new Promise(resolve=>setTimeout(resolve,10));
async function until(predicate){for(let i=0;i<200;i++){if(predicate())return;await wait();}throw Error('NATIVE_BROWSER_FIXTURE_TIMEOUT');}
function button(root,label){return [...root.querySelectorAll('button')].find(n=>n.textContent===label);}
function fixture(){
  const auth={currentUser:{uid:'synthetic-A'}},observers=new Set(),calls=[],pending=new Map(),submissions=new Map();
  const root=document.createElement('section'),form=document.createElement('section'),submitButton=document.createElement('button');
  form.id='harness-checklist';submitButton.className='submit-project';submitButton.textContent='Submit to Project';form.append(submitButton);
  document.getElementById('fixture').append(form,root);
  const app={options:{projectId:'pal-safety-hub-staging'}},payload={date:'2026-10-29',inspector_name:'Synthetic inspector',harness_1:'Yes'};
  let mode='enabled',serial=0,intercept=async(_name,value)=>value;
  const options={app,auth,readActivationMode:()=>mode,
    onAuthStateChanged:(a,next,error)=>{check(a===auth);const o={next,error};observers.add(o);next(auth.currentUser);return()=>observers.delete(o);},
    getFunctions:(a,region)=>{check(a===app&&region==='us-central1');return {};},
    httpsCallable:(_functions,name)=>async body=>{
      calls.push(name);check(auth.currentUser?.uid==='synthetic-A');
      const op=body.idempotencyKey?await digest(['linked-field-submission-v1','operation','synthetic-A',body.idempotencyKey]):null;
      let value;
      if(name==='prepareLinkedFieldPendingV1'){
        const id='p_'+await digest(['linked-field-pending-v1','operation','synthetic-A',body.idempotencyKey]);
        check(!pending.has(id));pending.set(id,{version:'canonical-inspection-pending-v1',actorUid:'synthetic-A',request:copy(body)});value={status:'pending-created'};
      }else if(name==='getLinkedFieldPendingV1')value={pending:pending.get(body.pendingId)||null};
      else if(name==='listLinkedFieldPendingV1')value={items:[...pending].filter(([,p])=>p.request.projectId===body.projectId&&p.request.formType===body.formType)
        .map(([pendingId,p])=>({pendingId,formType:p.request.formType,createdAt:{seconds:100,nanoseconds:0}})),nextAfter:null};
      else if(name==='submitLinkedEmployeeFieldFormV2'){
        check(!submissions.has('s_'+op));submissions.set('s_'+op,copy(body));throw Error('SYNTHETIC_LOST_ACK');
      }else if(name==='reconcileLinkedEmployeeFieldSubmissionV1'){
        check(JSON.stringify(submissions.get('s_'+op))===JSON.stringify(body));value={status:'completed',submissionId:'s_'+op,correlationId:body.correlationId};
      }else if(name==='listLinkedEmployeeFieldHistoryV1')value={scope:body.scope,items:[...submissions].map(([id,r])=>({id,formKey:r.formType,status:'completed',createdAt:{seconds:100,nanoseconds:0}})),nextAfter:null};
      else if(name==='getLinkedEmployeeFieldRecordV1'){
        const r=submissions.get(body.submissionId);check(r&&r.projectId===body.projectId);
        value={id:body.submissionId,formKey:r.formType,status:'completed',documentData:copy(r.boundedFormPayload),createdAt:{seconds:100,nanoseconds:0}};
      }else throw Error('NATIVE_BROWSER_UNEXPECTED_ROUTE');
      return {data:await intercept(name,copy(value))};
    }};
  return {options,root,form,submitButton,payload,observers,calls,pending,submissions,
    newId:()=> 'native-operation-'+(++serial),mode:value=>mode=value,intercept:fn=>intercept=fn,
    emit:user=>{auth.currentUser=user;for(const o of [...observers])o.next(user);}};
}
export async function runNativeRecoveryFixture(){
  const guard=globalThis.__palNativeGuard,result=document.getElementById('result');let passed=0;
  const stage=name=>{check(!guard.failed);guard.stages.push(name);passed++;};
  try{
    // Only namespace inspection: captured SDK functions are NEVER called.
    for(const [api,names] of [[sdkApp,['initializeApp']],[sdkAuth,['getAuth','onAuthStateChanged']],
      [sdkStore,['getFirestore','doc','getDoc']],[sdkFunctions,['getFunctions','httpsCallable']],[sdkStorage,['getStorage']]]){
      for(const name of names)check(typeof api[name]==='function');
    }
    check(PAL_LINKED_FIELD_HISTORY_MODE==='disabled'&&PAL_LINKED_INSPECTION_SUBMISSION_MODE==='disabled');stage('CAPTURED_SDK_NAMESPACE_ONLY');
    const f=fixture(),sender=createLinkedFieldInspectionSubmissionPage({...f.options,
      readSelection:()=>({form:f.form,formType:'harness-checklist',projectId:'synthetic-project'}),newId:f.newId});
    check(f.calls.length===0);
    const submit=createFixtureSubmit({document,window,URLSearchParams,isLinkedInspection,palLinkedInspectionSubmission:sender,
      PAL_LINKED_INSPECTION_SUBMISSION_MODE:'enabled',
      getActiveDocumentForm:()=>({active:f.form,form:{dataset:{saveKey:'harness-checklist'}},data:f.payload})});
    const notices=[];window.toastPalMessage=text=>notices.push(text);let done;
    f.submitButton.addEventListener('click',()=>{done=submit();});f.submitButton.focus();f.submitButton.click();await done;
    check(f.submitButton.disabled===false&&f.pending.size===1&&f.submissions.size===1);
    check(f.calls.filter(n=>n==='submitLinkedEmployeeFieldFormV2').length===1);check(notices.length===1&&/not confirmed/.test(notices[0]));
    const sent=f.calls.length;f.submitButton.click();await done;check(f.calls.length===sent);sender.close();check(f.observers.size===0);stage('INLINE_SUBMIT_LOST_ACK_NO_RESEND');
    const page=createLinkedFieldHistoryPage({root:f.root,...f.options});check(f.calls.length===sent);check(page.selectProject('synthetic-project'));
    button(f.root,'Recover: Harness checklist').click();check(f.calls.length===sent);
    button(f.root,'List saved requests').click();await until(()=>button(f.root,'Open saved request'));
    button(f.root,'Open saved request').click();await until(()=>button(f.root,'Verify opened request'));
    button(f.root,'Verify opened request').click();await until(()=>f.root.textContent.includes('Confirmed submission'));
    check(f.calls.filter(n=>n==='submitLinkedEmployeeFieldFormV2').length===1);stage('FRESH_PAGE_READ_ONLY_CONFIRM');
    button(f.root,'My linked forms').click();await until(()=>button(f.root,'Harness checklist'));
    button(f.root,'Harness checklist').click();await until(()=>f.root.textContent.includes('Synthetic inspector'));stage('AUTHORIZED_HISTORY_SYNTHETIC_RPC');
    const oldList=button(f.root,'List saved requests'),oldDetail=button(f.root,'Harness checklist');
    f.emit({uid:'synthetic-B'});check(!f.root.textContent.includes('Synthetic inspector'));check(!f.root.textContent.includes('Saved inspection requests'));
    const before=f.calls.length;check(page.selectProject('new-project'));oldList.click();oldDetail.click();await wait();check(f.calls.length===before);
    f.emit({uid:'synthetic-A'});check(f.calls.length===before);stage('NATIVE_DOM_AUTH_TRANSITIONS_AND_DETACHED_CONTROLS');
    check(page.selectProject('synthetic-project'));button(f.root,'Recover: Harness checklist').click();button(f.root,'List saved requests').click();
    await until(()=>button(f.root,'Open saved request'));let resume,entered;
    const started=new Promise(resolve=>entered=resolve);f.intercept(async(name,value)=>{
      if(name==='getLinkedFieldPendingV1'){entered();await new Promise(resolve=>resume=resolve);}return value;
    });
    button(f.root,'Open saved request').click();await started;page.selectProject('other-project');resume();
    await wait();await wait();check(!button(f.root,'Verify opened request'));check(!f.root.textContent.includes('Synthetic inspector'));
    page.close();check(f.observers.size===0);stage('STALE_PENDING_REPLY_AND_DISPOSAL');
    const g=fixture(),reentrant=createLinkedFieldHistoryPage({root:g.root,...g.options});
    check(reentrant.selectProject('synthetic-project'));button(g.root,'Recover: Harness checklist').click();
    const originalCreate=document.createElement;let switched=false;const prior=g.calls.length;
    try{
      document.createElement=function(...args){if(!switched){switched=true;g.emit(null);}return originalCreate.apply(this,args);};
      button(g.root,'List saved requests').click();
    }finally{document.createElement=originalCreate;}
    await wait();check(switched&&g.calls.length===prior&&!g.root.textContent.includes('Saved inspection requests'));
    reentrant.close();check(g.observers.size===0);stage('NATIVE_DOM_REENTRANT_AUTH_CLEAR');
    check(guard.networkAttempts===0&&guard.violations===0&&!guard.failed);
    check(performance.getEntriesByType('resource').every(entry=>!/^https?:/.test(entry.name)));
    check(passed===7);guard.finished=true;clearTimeout(guard.timer);
    result.textContent='P8_NATIVE_BROWSER_UI_PASS|SDK_IMPORT_ONLY|SYNTHETIC_AUTH_RPC|7_CASES|NO_ACTIVATION';result.dataset.status='PASS';
  }catch{
    guard.failed=true;guard.finished=true;clearTimeout(guard.timer);
    result.textContent='P8_NATIVE_BROWSER_UI_FAIL|NO_RETRY|NO_RELEASE_CREDIT';result.dataset.status='FAIL';
  }
}
