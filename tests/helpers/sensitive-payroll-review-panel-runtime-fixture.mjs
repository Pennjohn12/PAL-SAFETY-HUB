// Full LOCAL source composition with synthetic DOM/RPC/Auth/Firestore ports.
// No real transport authentication, SDK evaluation, emulator or network evidence.
import assert from 'node:assert/strict';
import {payrollReviewFixture} from './sensitive-payroll-review-fixture.mjs';
import {buildPayrollReviewRuntimeSource} from '../../tools/package6-payroll-review-runtime-source.mjs';
import {loadPayrollReviewRuntimeQualificationSource} from '../../tools/package6-payroll-review-runtime-qualification.mjs';
import {createSensitivePayrollReviewPanel} from '../../assets/js/security/sensitive-payroll-review-panel.js';

const project='pal-safety-hub-staging',route='getSensitivePayrollReviewV1';
const bundle=buildPayrollReviewRuntimeSource();
assert.equal(bundle.manifest.entry,'functions/sensitive-payroll-review-runtime-candidate.js');
assert.equal(bundle.manifest.factory,'createSensitivePayrollReviewRuntimeCandidate');
assert.deepEqual(bundle.manifest.routes,[route]);
// Reuses the exact-pinned closure loader; it admits only captured local files
// and built-in crypto/util, never resolves an SDK or a package from node_modules.
const createRuntime=loadPayrollReviewRuntimeQualificationSource(bundle);
class HttpsError extends Error {constructor(code,message){super(message);this.code=code;}}

function syntheticDom(){
  class Element {
    constructor(tag){this.tag=tag;this.parent=null;this.children=[];this.attributes={};this.listeners=new Map();this.text='';this.value='';this.hidden=false;this.disabled=false;}
    get isConnected(){return this===host||this.parent?.isConnected===true;}
    set textContent(value){this.text=value;this.replaceChildren();}
    get textContent(){return this.text+this.children.map(node=>node.textContent).join('');}
    appendChild(node){this.children.push(node);node.parent=this;return node;}
    replaceChildren(...nodes){for(const child of this.children)child.parent=null;this.children=[];for(const node of nodes)this.appendChild(node);}
    setAttribute(key,value){this.attributes[key]=value;}
    addEventListener(event,handler){if(!this.listeners.has(event))this.listeners.set(event,new Set());this.listeners.get(event).add(handler);}
    removeEventListener(event,handler){this.listeners.get(event)?.delete(handler);}
    fire(event){return Promise.all([...this.listeners.get(event)||[]].map(handler=>handler({preventDefault(){}})));}
  }
  const host=new Element('main');return {host,document:{createElement:tag=>new Element(tag)}};
}
const descendants=node=>[node,...node.children.flatMap(descendants)];

export function panelRuntimeFixture(){
  const f=payrollReviewFixture(),dom=syntheticDom();
  // Browser and Admin apps are separate objects; each provider must bind its own.
  const browserApp={options:{projectId:project}},adminApp={options:{projectId:project}},auth={app:browserApp,currentUser:{uid:f.uid}};
  const db={...f.options.db,projectId:project},adminAuth={...f.options.authApi,app:adminApp};
  let observer,serverMode='enabled',browserMode='enabled',mappedRoute=route,afterResponse=async()=>{},sequence=0;
  const counts={browserProviders:0,rpc:0,adminProviders:0,registrations:0,stops:0};
  const requests=[],results=[],errors=[];
  const routes=createRuntime({app:adminApp,getFirestore:app=>{assert.equal(app,adminApp);counts.adminProviders++;return db;},
    getAuth:app=>{assert.equal(app,adminApp);counts.adminProviders++;return adminAuth;},
    onCall:(caps,handler)=>{
      assert.deepEqual(caps,{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,
        serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'});
      counts.registrations++;return handler;
    },HttpsError,now:f.options.now,readActivationMode:()=>serverMode,serverTimestamp:f.options.serverTimestamp,
    serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'});
  assert.deepEqual(Object.keys(routes),[route]);
  const options={...dom,app:browserApp,auth,onIdTokenChanged:(supplied,next)=>{assert.equal(supplied,auth);observer=next;next(auth.currentUser);return()=>counts.stops++;},
    getFunctions:(app,region)=>{assert.equal(app,browserApp);assert.equal(region,'us-central1');counts.browserProviders++;return {app};},
    httpsCallable:(functions,name)=>{
      assert.equal(functions.app,browserApp);assert.equal(name,route);
      // Explicit mismatch injection models an unavailable transport route map;
      // the panel still must request the literal real candidate route above.
      if(mappedRoute!==name)throw Error('Synthetic route unavailable');
      return async data=>{
        counts.rpc++;assert.deepEqual(Object.keys(data).sort(),['correlationId','payrollId','purpose']);
        requests.push(structuredClone(data));
        // The synthetic server context is supplied independently of browser data.
        // This does NOT verify token signatures or claim actual Firebase Auth.
        const request={auth:structuredClone(f.auth),data:structuredClone(data),rawRequest:{synthetic:true}};
        try{
          const result=await routes[name](request);
          results.push({status:result.status,keys:Object.keys(result),id:result.record.id});
          await afterResponse();return {data:result};
        }catch(error){errors.push({message:error.message,code:error.code});throw error;}
      };
    },readActivationMode:()=>browserMode,createCorrelationId:()=>`panel-runtime-correlation-${++sequence}`};
  function nodes(){
    const root=dom.host.children[0],all=descendants(root);
    const field=label=>all.find(node=>node.tag==='label'&&node.children[0].textContent===label).children[1];
    return {root,project:field('Project ID'),payroll:field('Payroll ID'),purpose:field('Purpose of review'),button:all.find(node=>node.tag==='button'),
      status:all.find(node=>node.attributes.role==='status'),private:all.find(node=>node.attributes.role==='region')};
  }
  return {f,options,browserApp,adminApp,auth,db,counts,requests,results,errors,source:bundle.manifest,
    make:()=>createSensitivePayrollReviewPanel(options),nodes,
    async fill(){const n=nodes();for(const [key,value] of [['project','project-1'],['payroll','payroll-1'],['purpose','Synthetic payroll processing']]){n[key].value=value;await n[key].fire('input');}return n;},
    change:uid=>{auth.currentUser=uid?{uid}:null;observer(auth.currentUser);},
    serverMode:value=>serverMode=value,browserMode:value=>browserMode=value,route:value=>mappedRoute=value,afterResponse:fn=>afterResponse=fn};
}
