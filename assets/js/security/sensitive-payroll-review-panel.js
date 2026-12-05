// INACTIVE: mounted only by an explicit caller with an existing app/Auth pair.
// No catalog, SDK import, app initialization or active-page registration.
import {createSensitivePayrollReviewPage} from './sensitive-payroll-review-page.js';
import {createSensitivePayrollReviewControls} from './sensitive-payroll-review-controls.js';

export function createSensitivePayrollReviewPanel(options){
  let root,button,status,workspace,controls,closed=false,workspaceClosed=false;
  function closeWorkspace(){if(workspaceClosed||!workspace)return;workspaceClosed=true;workspace.close();}
  function close(){
    if(closed)return;closed=true;
    try{controls?.close();}catch{}
    try{closeWorkspace();}catch{}
    // Leave the host and its unrelated children intact. Only this panel is hidden.
    try{if(root)root.hidden=true;}catch{}
    try{if(button)button.disabled=true;if(status)status.textContent='Review unavailable.';}catch{}
  }
  try{
    const keys=['host','document','app','auth','onIdTokenChanged','getFunctions','httpsCallable','readActivationMode','createCorrelationId'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)throw Error();
    const v=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return [key,d.value];}));
    if(v.host?.isConnected!==true||typeof v.host.appendChild!=='function'||typeof v.document?.createElement!=='function'||typeof v.createCorrelationId!=='function')throw Error();
    const make=(tag,text)=>{const node=v.document.createElement(tag);if(text!==undefined)node.textContent=text;return node;};
    root=make('section');root.setAttribute('aria-label','Protected payroll review');
    root.appendChild(make('h2','Protected payroll review'));
    root.appendChild(make('p','Enter the project and payroll identifiers and the purpose of this review.'));
    function field(labelText,tag,maxLength){
      // Wrapping labels avoid generated IDs and collisions between panel instances.
      const label=make('label');label.appendChild(make('span',labelText));
      const input=make(tag);input.value='';input.required=true;input.maxLength=maxLength;
      input.setAttribute('autocomplete','off');input.spellcheck=false;
      if(tag==='input')input.type='text';
      label.appendChild(input);root.appendChild(label);return input;
    }
    const projectSelect=field('Project ID','input',128),payrollSelect=field('Payroll ID','input',128),purposeInput=field('Purpose of review','textarea',240);
    purposeInput.minLength=8;purposeInput.rows=3;
    button=make('button','Review');button.type='button';button.disabled=true;root.appendChild(button);
    status=make('p','Review unavailable.');status.setAttribute('role','status');status.setAttribute('aria-live','polite');status.setAttribute('aria-atomic','true');root.appendChild(status);
    const container=make('div');container.hidden=true;container.setAttribute('role','region');container.setAttribute('aria-label','Protected payroll details');root.appendChild(container);
    workspace=createSensitivePayrollReviewPage({app:v.app,auth:v.auth,onIdTokenChanged:v.onIdTokenChanged,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode,container,document:v.document});
    v.host.appendChild(root);
    if(root.isConnected!==true)throw Error();
    controls=createSensitivePayrollReviewControls({workspace:Object.freeze({...workspace,close:closeWorkspace}),projectSelect,payrollSelect,purposeInput,reviewButton:button,statusElement:status,createCorrelationId:v.createCorrelationId});
    if(root.isConnected!==true||button.disabled)throw Error();
    return Object.freeze({close});
  }catch{close();throw Error('PAYROLL_REVIEW_UNAVAILABLE');}
}
