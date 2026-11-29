// Actual extracted page host + real panel/page/controls + source-pinned runtime.
// Only synthetic DOM, Auth, transport and in-memory database ports. No SDK/network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {panelRuntimeFixture} from './sensitive-payroll-review-panel-runtime-fixture.mjs';
import {createSensitivePayrollReviewPanel} from '../../assets/js/security/sensitive-payroll-review-panel.js';

const source=fs.readFileSync(new URL('../../projects.html',import.meta.url),'utf8');
const begin='  // P6_PROTECTED_PAYROLL_HOST_BEGIN',end='  // P6_PROTECTED_PAYROLL_HOST_END';
assert.equal(source.split(begin).length,2);assert.equal(source.split(end).length,2);
const block=source.slice(source.indexOf(begin),source.indexOf(end)+end.length);
const disabled='const PAL_PAYROLL_REVIEW_UI_ENABLED = false;';
assert.equal(block.split(disabled).length,2);
function actualFunction(name){
  const match=new RegExp('  (?:async )?function '+name+'\\(').exec(source);
  assert.ok(match);const stop=source.indexOf('\n  }',match.index);assert.ok(stop>match.index);
  return source.slice(match.index,stop+4);
}
function activeClass(initial){let active=initial;return {contains:name=>name==='active'&&active,add:name=>{if(name==='active')active=true;},remove:name=>{if(name==='active')active=false;}};}
export function deferred(){let resolve;const promise=new Promise(done=>resolve=done);return {promise,resolve};}
export function hostRuntimeFixture({enabled=true}={}){
  const p=panelRuntimeFixture(),host=p.options.host,document=p.options.document;
  host.hidden=true;
  const elements={
    'protected-payroll-review-host':host,'protected-payroll-review-launch':{hidden:true},
    'view-detail':{classList:activeClass(true)},'view-projects':{classList:activeClass(false)},
    'view-login':{classList:activeClass(false)},'tab-field-forms':{classList:activeClass(true)}
  };
  document.getElementById=id=>elements[id]??null;
  document.querySelectorAll=query=>query==='.view'?['view-detail','view-projects','view-login'].map(id=>elements[id]):[];
  const listeners=new Map(),observers=[],panels=[];
  let onRegister=()=>{},onStop=()=>{},signout=async()=>{},sequence=0;
  const window={addEventListener(name,callback){if(!listeners.has(name))listeners.set(name,[]);listeners.get(name).push(callback);}};
  const ports={PAL_IS_STAGING:true,linkedHistoryApp:p.browserApp,auth:p.auth,currentUser:{uid:p.f.uid},currentProject:{id:'project-1'},document,window,
    createSensitivePayrollReviewPanel(options){const panel=createSensitivePayrollReviewPanel(options);panels.push(panel);return panel;},
    onIdTokenChanged(auth,next){
      const entry={active:true,stops:0};observers.push(entry);
      const stop=p.options.onIdTokenChanged(auth,next);onRegister(entry);
      return ()=>{entry.stops++;entry.active=false;stop();onStop(entry);};
    },
    linkedHistoryGetFunctions:p.options.getFunctions,linkedHistoryCallable:p.options.httpsCallable,
    crypto:{randomUUID:()=>`host-runtime-correlation-${++sequence}`},
    clearSensitiveVaultView(){},clearMyEmployeeCenterPrivateState(){},resetLocalBackupVerification(){},
    signOut:auth=>signout(auth)};
  // Same-realm evaluation preserves the app's strict plain-object contract.
  // Only this in-memory host copy is test-enabled; captured page bytes stay false.
  const evaluated=enabled?block.replace(disabled,'const PAL_PAYROLL_REVIEW_UI_ENABLED = true;'):block;
  const api=new Function(...Object.keys(ports),`'use strict';\nlet employeeCenterAuthGeneration=0; const unsubProjects=null;\n${evaluated}\n${actualFunction('showView')}\n${actualFunction('doLogout')}\nreturn {open:openProtectedPayrollReview,close:closeProtectedPayrollReview,showView,logout:doLogout,setPageUser:user=>{currentUser=user;}};`)(...Object.values(ports));
  return {...p,...api,host,elements,observers,panels,
    // setPageUser models settled outer-page state only, not the real Auth handler.
    onRegister:fn=>onRegister=fn,onStop:fn=>onStop=fn,signout:fn=>signout=fn,
    dispatch:name=>{for(const listener of listeners.get(name)||[])listener();}};
}
