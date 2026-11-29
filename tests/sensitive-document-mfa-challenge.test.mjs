import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createSensitiveDocumentMfaChallenge} from '../assets/js/security/sensitive-document-mfa-challenge.js';

function deferred() {let resolve, reject; const promise = new Promise((r,j) => {resolve=r; reject=j;}); return {promise,resolve,reject};}
const errorFor = () => ({code:'auth/multi-factor-auth-required',customData:{appName:'PAL',operationType:'signIn'}});
function fixture() {
  const calls=[], states=[];
  const app={options:{projectId:'pal-safety-hub-staging'}}, auth={app,name:'PAL',currentUser:null};
  const s={mode:'enabled',current:true,seconds:2100000000,input:'',clearFailure:false,
    verifierGate:null,sendGate:null,resolveGate:null,resolveError:null,clearError:false,
    resolverEntered:deferred(),verifierEntered:deferred(),sendEntered:deferred(),resolveEntered:deferred(),
    user:{uid:'existing-user',emailVerified:true},operationType:'signIn',observed:null};
  class PhoneAuthProvider {
    constructor(a) {assert.equal(a,auth);}
    async verifyPhoneNumber(options,verifier) {
      assert.equal(verifier,s.verifier);assert.equal(options.session,s.session);
      calls.push('send');s.sendEntered.resolve();if(s.sendGate) await s.sendGate.promise;
      return 'synthetic-verification';
    }
    static credential(id,code) {assert.equal(id,'synthetic-verification');assert.match(code,/^\d{6}$/);calls.push('credential');return {id,code};}
  }
  const sdk={PhoneAuthProvider,PhoneMultiFactorGenerator:{assertion:c=>({c})},
    multiFactor:()=>{throw Error('Enrollment forbidden');},reload:async()=>{throw Error('Enrollment forbidden');},
    signOut:async()=>{throw Error('Automatic sign-out forbidden');},
    getMultiFactorResolver(a,error) {
      assert.equal(a,auth);assert.equal(error.code,'auth/multi-factor-auth-required');calls.push('resolver');
      s.session={synthetic:true};s.resolverEntered.resolve();
      return {session:s.session,hints:[{uid:'factor-1',factorId:'phone',phoneNumber:'+1******0123'}],
        async resolveSignIn(assertion) {
          assert.match(assertion.c.code,/^\d{6}$/);calls.push('resolve');s.resolveEntered.resolve();
          if(s.resolveGate) await s.resolveGate.promise;
          if(s.resolveError) throw s.resolveError;
          auth.currentUser=s.user;
          if(s.observed) s.observed();
          return {user:s.user,operationType:s.operationType};
        }};
    }};
  const host=createSensitiveDocumentMfaChallenge({app,auth,sdk,readActivationMode:()=>s.mode,
    captureContext:()=>({current:()=>s.current}),now:()=>s.seconds,
    verifierFactory:async()=>{calls.push('verifier');s.verifierEntered.resolve();if(s.verifierGate) await s.verifierGate.promise;
      s.verifier={clear(){calls.push('clear');if(s.clearError) throw Error('PRIVATE cleanup');}};return s.verifier;},
    publish:state=>states.push(state),clearCode:()=>{if(s.clearFailure) throw Error('PRIVATE DOM');s.input='';}});
  return {app,auth,sdk,s,calls,states,host};
}
async function ready(f) {assert.equal(f.host.offer(errorFor()),true);assert.equal((await f.host.send()).phase,'code');}

test('disabled mount and offers touch no resolver, verifier, SMS or private error properties',async()=>{
  const f=fixture();f.s.mode='disabled';
  const error=new Proxy({},{get(){throw Error('must not inspect');}});
  assert.equal(f.host.offer(error),false);await f.host.send();await f.host.verify('123456');
  assert.equal(f.host.view().phase,'idle');assert.deepEqual(f.calls,[]);assert.deepEqual(f.states,[]);
});

test('same-app sign-in error offers only; explicit Send and Verify compose existing controller and SDK adapter',async()=>{
  const f=fixture(),error=errorFor();assert.equal(f.host.offer(error),true);
  assert.deepEqual(f.calls,[]);assert.equal(f.host.blocksPasswordLogin(),true);
  await f.host.send();assert.deepEqual(f.calls,['resolver','verifier','send']);
  f.s.input='123456';assert.equal((await f.host.verify(f.s.input)).phase,'awaiting-auth');
  assert.equal(f.s.input,'');assert.equal(f.auth.currentUser,f.s.user);
  assert.equal(f.calls.filter(x=>x==='resolve').length,1);assert.equal(f.calls.filter(x=>x==='clear').length,1);
  assert.equal(JSON.stringify(f.states).includes('123456'),false);
  assert.equal(JSON.stringify(f.states).includes('0123'),false);
  assert.equal(JSON.stringify(f.states).includes('freshMfa'),false);
  await f.host.accountChanged();assert.equal(f.host.view().phase,'idle');
  assert.equal(f.host.offer(error),false);
});

test('wrong app, project, operation, account, context and getters refuse before SDK activity',()=>{
  for(const change of [f=>f.app.options.projectId='production',f=>f.auth.app={},f=>f.auth.currentUser={uid:'other'},f=>f.s.current=false]){
    const f=fixture();change(f);assert.equal(f.host.offer(errorFor()),false);assert.deepEqual(f.calls,[]);
  }
  for(const error of [{code:'auth/wrong-password'}, {...errorFor(),customData:{appName:'other',operationType:'signIn'}},
    {...errorFor(),customData:{appName:'PAL',operationType:'reauthenticate'}},new Proxy({},{get(){throw Error('private');}})]){
    const f=fixture();assert.equal(f.host.offer(error),false);assert.deepEqual(f.calls,[]);
  }
});

test('duplicate Send, Verify and password attempts never create another mutation',async()=>{
  const f=fixture();f.s.sendGate=deferred();assert.equal(f.host.offer(errorFor()),true);
  const first=f.host.send();await f.s.sendEntered.promise;
  await f.host.send();assert.equal(f.host.offer(errorFor()),false);assert.equal(f.host.blocksPasswordLogin(),true);
  f.s.sendGate.resolve();await first;f.s.resolveGate=deferred();const verification=f.host.verify('123456');
  await f.s.resolveEntered.promise;await f.host.verify('123456');await f.host.send();
  f.s.resolveGate.resolve();await verification;
  assert.equal(f.calls.filter(x=>x==='send').length,1);assert.equal(f.calls.filter(x=>x==='resolve').length,1);
});

test('uncertain SMS send keeps document sign-in blocked after cleanup and refuses a replacement challenge',async()=>{
  const f=fixture();f.s.sendGate=deferred();assert.equal(f.host.offer(errorFor()),true);
  const sent=f.host.send();await f.s.sendEntered.promise;f.s.sendGate.reject(Error('PRIVATE uncertain SMS'));
  await sent;assert.equal(f.host.view().phase,'blocked');assert.equal(f.host.blocksPasswordLogin(),true);
  assert.equal(await f.host.cancel(),false);assert.equal(await f.host.accountChanged(),false);
  assert.equal(f.host.offer(errorFor()),false);await f.host.send();await f.host.verify('123456');
  assert.equal(f.calls.filter(c=>c==='send').length,1);assert.equal(f.calls.filter(c=>c==='clear').length,1);
  assert.equal(f.calls.includes('resolve'),false);assert.equal(JSON.stringify(f.states).includes('PRIVATE'),false);
});

test('cancel during verifier creation drains late verifier and withholds SMS and stale publication',async()=>{
  const f=fixture();f.s.verifierGate=deferred();f.host.offer(errorFor());const send=f.host.send();
  await f.s.verifierEntered.promise;await f.host.cancel();
  assert.equal(f.host.blocksPasswordLogin(),true);f.s.verifierGate.resolve();await send;
  assert.equal(f.calls.includes('send'),false);assert.equal(f.calls.filter(x=>x==='clear').length,1);
  assert.equal(f.host.view().phase,'idle');assert.equal(f.states.some(x=>x.phase==='code'),false);
});

test('navigation, account or activation changes while SMS is pending cannot expose code UI or resend',async()=>{
  for(const change of [async f=>{f.s.current=false;await f.host.navigationChanged();},async f=>{f.auth.currentUser={uid:'other'};await f.host.accountChanged();},async f=>{f.s.mode='disabled';}]){
    const f=fixture();f.s.sendGate=deferred();f.host.offer(errorFor());const sent=f.host.send();await f.s.sendEntered.promise;
    await change(f);await f.host.send();f.s.sendGate.resolve();const settled=await sent;
    assert.deepEqual(settled,f.host.view());
    assert.equal(f.calls.filter(x=>x==='send').length,1);assert.equal(f.states.some(x=>x.phase==='code'),false);
    assert.equal(f.calls.filter(x=>x==='clear').length,1);
  }
});

test('Auth observer during resolving owns app entry; retired challenge never claims success or signs out',async()=>{
  const f=fixture();await ready(f);f.s.observed=()=>{void f.host.accountChanged();};
  const settled=await f.host.verify('123456');assert.deepEqual(settled,f.host.view());
  assert.equal(f.auth.currentUser,f.s.user);assert.equal(f.states.some(x=>x.phase==='awaiting-auth'),false);
  assert.equal(f.host.view().phase,'blocked');assert.equal(f.host.offer(errorFor()),false);
  assert.equal(f.calls.filter(x=>x==='resolve').length,1);assert.equal(f.calls.filter(x=>x==='clear').length,1);
});

test('uncertain verification, wrong operation, failed cleanup and uncleared code remain blocked',async()=>{
  for(const change of [f=>f.s.resolveError=Error('PRIVATE token'),f=>f.s.operationType='reauthenticate',f=>f.s.clearError=true]){
    const f=fixture();await ready(f);change(f);await f.host.verify('123456');
    assert.equal(f.host.view().phase,'blocked');assert.equal(f.host.blocksPasswordLogin(),true);
    assert.equal(JSON.stringify(f.states).includes('PRIVATE'),false);
  }
  const f=fixture();await ready(f);f.s.clearFailure=true;await f.host.verify('123456');
  assert.equal(f.host.view().phase,'blocked');assert.equal(f.calls.includes('resolve'),false);
});

test('expired code and missing current context refuse the actual verification call',async()=>{
  for(const change of [f=>f.s.seconds+=301,f=>f.s.current=false,f=>f.s.mode='disabled']){
    const f=fixture();await ready(f);change(f);await f.host.verify('123456');
    assert.equal(f.calls.includes('resolve'),false);assert.equal(f.states.some(x=>x.phase==='awaiting-auth'),false);
  }
});

const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8').replaceAll('\r\n','\n');
function loginSource() {
  const a=page.indexOf('  async function doLogin()'),b=page.indexOf('  async function doRegister()',a);
  assert.ok(a>0&&b>a);const source=page.slice(a,b);
  assert.ok(source.includes('sensitiveDocumentMfaChallenge.blocksPasswordLogin()'));
  assert.ok(source.includes('sensitiveDocumentMfaChallenge.offer(e)'));return source;
}
test('actual doLogin error branch offers MFA without falling through to password success or duplicate sign-in',async()=>{
  const f=fixture(),nodes={'login-email':{value:'synthetic@example.invalid'},'login-password':{value:'synthetic-only'},
    'login-btn':{},'login-error':{classList:{remove(){}}},'view-login':{classList:{contains:()=>true}}};let signIns=0,enteredApp=0;
  const c=vm.createContext({document:{getElementById:id=>nodes[id]},auth:f.auth,loginInProgress:false,
    employeeCenterAuthGeneration:0,documentMfaNavigationEpoch:0,currentProject:null,sensitiveDocumentMfaChallenge:f.host,
    signInWithEmailAndPassword:async()=>{signIns++;throw errorFor();},setTimeout:()=>0,
    showError:()=>{throw Error('Unexpected password-only error');},friendlyError:()=>'',console:{warn(){}},
    clearMyEmployeeCenterPrivateState:()=>{enteredApp++;},updateUserUI:()=>{enteredApp++;}});
  vm.runInContext(loginSource()+'\nthis.login=doLogin;',c);
  await c.login();assert.equal(signIns,1);assert.equal(nodes['login-password'].value,'');
  assert.equal(f.host.view().phase,'offered');assert.equal(enteredApp,0);assert.deepEqual(f.calls,[]);
  await c.login();assert.equal(signIns,1);assert.equal(enteredApp,0);
});

function pageHost(enabled=false) {
  const f=fixture(),nodes=new Map(),events=new Map(),listened=[];
  for(const id of ['sensitive-document-mfa-challenge','sensitive-document-mfa-message','sensitive-document-mfa-send',
    'sensitive-document-mfa-verifier','sensitive-document-mfa-code','sensitive-document-mfa-verify','sensitive-document-mfa-cancel','login-email','login-password','view-login']){
    nodes.set(id,{value:'',hidden:true,isConnected:true,classList:{contains:()=>true},addEventListener(type,fn){events.set(id+':'+type,fn);listened.push(id+':'+type);}});
  }
  class RecaptchaVerifier {constructor(a,node,options){assert.equal(a,f.auth);assert.equal(node,nodes.get('sensitive-document-mfa-verifier'));assert.equal(options.size,'normal');f.calls.push('page-verifier');f.s.verifier=this;}clear(){f.calls.push('clear');}}
  const c=vm.createContext({createSensitiveDocumentMfaChallenge,linkedHistoryApp:f.app,auth:f.auth,PAL_IS_STAGING:true,
    ...f.sdk,RecaptchaVerifier,currentProject:null,document:{getElementById:id=>nodes.get(id)},
    window:{addEventListener:(type,fn)=>{events.set(type,fn);listened.push(type);}}});
  const a=page.indexOf('  // P6_MFA_CHALLENGE_HOST_BEGIN'),b=page.indexOf('  // P6_MFA_CHALLENGE_HOST_END',a);
  assert.ok(a>0&&b>a);let source=page.slice(a,b);
  assert.ok(source.includes('const PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = false;'));
  // Synthetic host execution only. Shipped page's literal false stays unchanged.
  if(enabled) source=source.replace('const PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = false;','const PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = true;');
  vm.runInContext(source+'\nthis.api=sensitiveDocumentMfaChallenge;',c);
  return {...f,nodes,events,listened,c,api:c.api};
}
test('actual inactive page host mounts without verifier, SDK effects or action listeners',async()=>{
  const f=pageHost();assert.deepEqual(f.calls,[]);assert.deepEqual(f.listened,[]);
  assert.equal(f.api.offer(errorFor()),false);await f.api.send();assert.deepEqual(f.calls,[]);
});
test('actual page host connects explicit actions and retires the captured project/navigation context',async()=>{
  const f=pageHost(true);assert.deepEqual(f.calls,[]);assert.equal(f.api.offer(errorFor()),true);
  assert.equal(f.nodes.get('sensitive-document-mfa-challenge').hidden,false);
  assert.ok(f.events.has('sensitive-document-mfa-send:click'));
  assert.ok(f.events.has('sensitive-document-mfa-verify:click'));
  await f.events.get('sensitive-document-mfa-send:click')();assert.equal(f.calls.filter(x=>x==='page-verifier').length,1);
  assert.equal(f.nodes.get('sensitive-document-mfa-code').disabled,false);
  f.nodes.get('sensitive-document-mfa-code').value='123456';f.c.currentProject={id:'other-project'};
  await f.events.get('sensitive-document-mfa-verify:click')();assert.equal(f.calls.includes('resolve'),false);
  assert.equal(f.nodes.get('sensitive-document-mfa-code').value,'');
  assert.equal(f.nodes.get('sensitive-document-mfa-challenge').hidden,true);
  assert.ok(f.events.has('login-email:input'));assert.ok(f.events.has('login-password:input'));
  assert.ok(f.events.has('pagehide'));assert.ok(f.events.has('popstate'));
  assert.ok(page.includes('void sensitiveDocumentMfaChallenge.accountChanged();'));
  assert.ok(page.includes("if (id !== 'view-login') retireDocumentMfaChallenge();"));
});

test('actual pending password attempt cannot rebind an old MFA error after input edits, navigation ABA or project change',async()=>{
  for(const transition of [f=>f.events.get('login-email:input')(),f=>f.events.get('login-password:input')(),
    f=>{f.c.retireDocumentMfaChallenge();f.c.retireDocumentMfaChallenge();},f=>{f.c.currentProject={id:'changed-project'};},
    f=>{f.nodes.get('view-login').classList.contains=()=>false;}]){
    const f=pageHost(true),pending=deferred(),entered=deferred();let signIns=0;
    f.nodes.get('login-email').value='synthetic@example.invalid';f.nodes.get('login-password').value='synthetic-only';
    f.nodes.set('login-btn',{});f.nodes.set('login-error',{classList:{remove(){}}});
    Object.assign(f.c,{loginInProgress:false,employeeCenterAuthGeneration:0,
      signInWithEmailAndPassword:()=>{signIns++;entered.resolve();return pending.promise;},setTimeout:()=>0,
      showError:()=>{throw Error('Stale error must not be displayed');},console:{warn(){throw Error('Stale error must be discarded');}}});
    vm.runInContext(loginSource()+'\nthis.login=doLogin;',f.c);
    const login=f.c.login();await entered.promise;transition(f);pending.reject(errorFor());await login;
    assert.equal(signIns,1);assert.equal(f.api.view().phase,'idle');assert.deepEqual(f.calls,[]);
    assert.equal(f.c.loginInProgress,false);assert.equal(f.nodes.get('login-btn').disabled,false);
  }
});

test('silent context or activation loss during verifier creation prevents SMS and drains the late owned verifier',async()=>{
  for(const change of [f=>f.s.current=false,f=>f.s.mode='disabled']){
    const f=fixture();f.s.verifierGate=deferred();f.host.offer(errorFor());const sent=f.host.send();
    await f.s.verifierEntered.promise;change(f);f.s.verifierGate.resolve();const result=await sent;
    assert.equal(f.calls.filter(x=>x==='send').length,0);
    assert.equal(f.calls.filter(x=>x==='clear').length,1);
    assert.equal(result.phase,'idle');assert.equal(f.states.some(x=>x.phase==='code'),false);
  }
});

test('silent late-verifier context loss with failed cleanup stays blocked without SMS or replacement flow',async()=>{
  const f=fixture();f.s.verifierGate=deferred();f.host.offer(errorFor());const sent=f.host.send();
  await f.s.verifierEntered.promise;f.s.current=false;f.s.clearError=true;f.s.verifierGate.resolve();await sent;
  assert.equal(f.calls.filter(x=>x==='send').length,0);assert.ok(f.calls.filter(x=>x==='clear').length>=1);
  assert.equal(f.host.view().phase,'blocked');f.s.current=true;assert.equal(f.host.offer(errorFor()),false);
  await f.host.send();assert.equal(f.calls.filter(x=>x==='verifier').length,1);
});

test('source exposes no enrollment, persistence, SDK download, automatic retry or app-entry capability',()=>{
  const source=fs.readFileSync(new URL('../assets/js/security/sensitive-document-mfa-challenge.js',import.meta.url),'utf8');
  for(const forbidden of ['localStorage','sessionStorage','indexedDB','console.','fetch(','.beginEnrollment(','.confirmEnrollment(','.signOut(', 'https://']) assert.equal(source.includes(forbidden),false,forbidden);
  assert.equal(source.includes("import {createPrivilegedSmsMfaController}"),true);
  assert.equal(source.includes("import {createPrivilegedSmsMfaSdkAdapter}"),true);
});
