// Current ordinary-file helpers with synthetic DOM/Storage/Firestore ports only.
// Establishes pre-change behavior; does NOT simulate/prove PAP, ACL/IAM, rules,
// Firebase tokens, real browser Auth or actual upload/download compatibility.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url));
assert.equal(createHash('sha256').update(page).digest('hex'),'d9e655421dc1abd78ebd7ec8c64f339c37ceb7c568a91d0cf098bbb18e7c426e','Reviewed dirty page drift: stop, do not rewrite it to match');
const source=page.toString('utf8'),now=1800000000000,url='https://example.invalid/synthetic-ordinary-download';
function section(name){
  const marker='  async function '+name+'(',start=source.indexOf(marker);
  assert.ok(start>=0&&source.indexOf(marker,start+marker.length)===-1);
  const tail=source.slice(start+marker.length),end=/\n  (?:async )?function [A-Za-z_$]/.exec(tail);
  assert.ok(end);return source.slice(start,start+marker.length+end.index);
}
function fixture(name,{failAt,offline=false}={}){
  const storage=Object.freeze({syntheticOnly:true}),db=Object.freeze({syntheticOnly:true}),controls=new Map(),events=[],writes=[],audits=[],toasts=[],opened=[];
  const file=Object.freeze({name:'synthetic.pdf',size:9,type:'application/pdf'});
  const get=id=>{if(!controls.has(id))controls.set(id,{value:'Synthetic',files:[file],disabled:false,textContent:'',classList:{contains:()=>false}});return controls.get(id);};
  get('cert-issue-date').value='2026-11-09';get('cert-exp-date').value='2027-11-09';
  const c={storage,db,currentProject:{id:'synthetic-project',name:'Synthetic'},currentUser:{uid:'synthetic-office',displayName:'Synthetic Office'},
    currentEmployeeId:'synthetic-employee',currentCertificationUploadedAt:'synthetic-old',currentNewHireReviewId:'synthetic-intake',
    allEmployees:[{id:'synthetic-employee',name:'Synthetic',certifications:[{uploadedAt:'synthetic-old',title:'Old synthetic',url:'https://example.invalid/old'}]}],
    allNewHireIntakes:[{id:'synthetic-intake',name:'Synthetic',certFiles:[]}],
    document:{getElementById:get},requireCloudConnection:()=>!offline,toast:value=>toasts.push(value),
    Date:class extends Date{constructor(...args){super(...(args.length?args:[now]));}static now(){return now;}},
    ref(actual,path){assert.equal(actual,storage);events.push({type:'ref',path});return Object.freeze({path});},
    async uploadBytes(reference,actualFile){assert.equal(actualFile,file);events.push({type:'upload',path:reference.path});if(failAt==='upload')throw Error('SYNTHETIC_STORAGE_DENIAL');},
    async getDownloadURL(reference){events.push({type:'url',path:reference.path});if(failAt==='url')throw Error('SYNTHETIC_STORAGE_DENIAL');return url;},
    doc(actual,...parts){assert.equal(actual,db);return parts.join('/');},
    async updateDoc(path,value){writes.push({path,value:JSON.parse(JSON.stringify(value))});},arrayUnion:(...values)=>values,
    serverTimestamp:()=> 'synthetic-time',async logAuditEvent(name,value){audits.push({name,value});},
    loadProjectDocs(){},loadProjectPhotos(){},async loadEmployees(){},async loadNewHireIntakes(){},openNewHireReview(){},openEmployeeDetail(){},
    closeModal(){},resetCertificationForm(){},isArchivedRecord:()=>false,console:{error(){}},
    window:{open(){const popup={opener:{synthetic:true},location:{replace:value=>opened.push(value)},close(){events.push({type:'popupClosed'});}};events.push({type:'popup'});return popup;}}
  };
  vm.createContext(c);vm.runInContext(section(name),c,{timeout:1000});
  return {c,file,get,events,writes,audits,toasts,opened,url,run:()=>c[name]({files:[file],value:'synthetic-input'})};
}
const cases=[
  ['handleDocUpload','projects/synthetic-project/docs/', 'projects/synthetic-project','documents'],
  ['handlePhotoUpload','projects/synthetic-project/photos/','projects/synthetic-project','photos'],
  ['saveCertification','employees/synthetic-employee/certifications/','employees/synthetic-employee','certifications'],
  ['updateCertification','employees/synthetic-employee/certifications/','employees/synthetic-employee','certifications'],
  ['uploadNewHireCertFiles','newHireIntakes/synthetic-intake/certs/','newHireIntakes/synthetic-intake','certFiles']
];
for(const [name,prefix,record,field]of cases)test(name+' keeps the existing ordinary storage-reference/URL/record contract with fake ports',async()=>{
  const f=fixture(name);await f.run();
  const uploads=f.events.filter(row=>row.type==='upload'),urls=f.events.filter(row=>row.type==='url');
  assert.equal(uploads.length,1);assert.equal(urls.length,1);assert.equal(urls[0].path,uploads[0].path);
  assert.equal(uploads[0].path,prefix+now+'_synthetic.pdf');assert.equal(f.writes.length,1);assert.equal(f.writes[0].path,record);
  assert.equal(f.writes[0].value[field][0].url,url);assert.equal(f.audits.length,1);
  assert.equal(f.events.some(row=>row.path?.startsWith('quarantine/')),false);
});
test('ordinary upload or URL failure cannot publish a new file URL or run success audit; no delete/retry is invented',async()=>{
  for(const [name]of cases)for(const failAt of ['upload','url']){
    const f=fixture(name,{failAt});await f.run();assert.equal(f.writes.length,0);assert.equal(f.audits.length,0);
    assert.equal(f.events.filter(row=>row.type==='upload').length,1);assert.equal(f.events.filter(row=>row.type==='url').length,failAt==='url'?1:0);
    assert.ok(f.toasts.some(value=>/failed|Could not/i.test(value)));assert.equal(f.opened.length,0);
  }
});
test('ordinary helpers preserve their no-cloud gate without manufacturing upload/download calls',async()=>{
  for(const [name]of cases){const f=fixture(name,{offline:true});await f.run();assert.equal(f.events.length,0);assert.equal(f.writes.length,0);}
});
test('existing stored-file opener uses its exact reference and closes failed popup; no sign-in means no URL request',async()=>{
  const path='newHireIntakes/synthetic-intake/certs/synthetic.pdf';
  const f=fixture('openNewHireStoredFile');await f.c.openNewHireStoredFile(encodeURIComponent(path));assert.deepEqual(f.opened,[url]);
  assert.equal(f.events.find(row=>row.type==='url').path,path);
  const denied=fixture('openNewHireStoredFile',{failAt:'url'});await denied.c.openNewHireStoredFile(encodeURIComponent(path));
  assert.equal(denied.opened.length,0);assert.equal(denied.events.filter(row=>row.type==='popupClosed').length,1);
  const signedOut=fixture('openNewHireStoredFile');signedOut.c.currentUser=null;await signedOut.c.openNewHireStoredFile(encodeURIComponent(path));assert.equal(signedOut.events.length,0);
});
