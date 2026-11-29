// Evaluate only generated local modules and injected model ports, no SDK graph.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentIntakeFactorySource} from '../tools/package6-document-intake-runtime-factory-source.mjs';
const built=buildDocumentIntakeFactorySource(),url=s=>'data:text/javascript;base64,'+Buffer.from(s).toString('base64');
const urls=new Map();
// Test-only map resolver; no native loader or production import bypass.
function generated(name){
  if(urls.has(name))return urls.get(name);
  const source=built.files[name].replace(/from '([^']+)'/g,(whole,spec)=>{
    if(spec.startsWith('node:'))return whole;
    const target=spec.slice(2);return 'from '+JSON.stringify(spec.startsWith('./')&&Object.hasOwn(built.files,target)?generated(target):new URL('../tools/'+spec,import.meta.url).href);
  });
  const result=url(source);urls.set(name,result);return result;
}
const entry=generated(built.manifest.entry),factoryModule=await import(entry);
const parent=new URL('./package6-document-intake-runtime-controller.test.mjs',import.meta.url),text=fs.readFileSync(parent,'utf8');
assert.equal(createHash('sha256').update(text).digest('hex'),'bd477af7da0fb0294eac400e02f48dc2c0c080ce572c5feca19caeeb397fc58c');
const cut=text.indexOf('\nconst {createDocumentHookHostFixture:fixture}=await import(');assert.ok(cut>0);
let prefix=text.slice(0,cut).replace(/(?<!['"])import\.meta\.url/g,JSON.stringify(parent.href));
prefix=prefix.replace(/from '\.\.\/tools\/([^']+)'/g,(_,name)=>`from '${new URL('../tools/'+name,import.meta.url).href}'`);
const prepared=await import(url(prefix+'\nexport {source};'));
let source="import {createDocumentIntakeFactories} from "+JSON.stringify(entry)+";\n"+prepared.source;
const begin=source.indexOf('    factories:{prepareHost(input)'),end=source.indexOf('\n  onController(',begin);assert.ok(begin>0&&end>begin);
source=source.slice(0,begin)+`    factories:{
      prepareHost(input){assembly=createDocumentIntakeFactories().prepareHost(input);values=assembly.valueContract;return assembly;},
      createLedger(input){ledger=createDocumentIntakeFactories().createLedger(input);return ledger;},
      createBinding(input){binding=createDocumentIntakeFactories().createBinding(input);return binding;},
      createWriter:input=>createDocumentIntakeFactories().createWriter(input),
      installWitness(...args){witness=createDocumentIntakeFactories().installWitness(...args);return witness;}}});`+source.slice(end);
const {createDocumentHookHostFixture:fixture}=await import(url(source));

test('generated factory source pins its existing inputs and binds actual imports without test-only free variables',()=>{
  assert.equal(Object.keys(built.files).length,8);assert.equal(urls.size,8);
  assert.deepEqual(Object.keys(factoryModule.createDocumentIntakeFactories()).sort(),['createBinding','createLedger','createWriter','installWitness','prepareHost']);
  for(const name of Object.keys(built.manifest.inputs))assert.throws(()=>buildDocumentIntakeFactorySource(n=>n===name?Buffer.from('drift'):fs.readFileSync(new URL('../tools/'+n,import.meta.url))));
  assert.equal(built.manifest.executionReady,false);
});

test('generated ESM factories share the exact value contract through all eight application cases and closure',async()=>{
  const x=await fixture();x.f.enable();
  for(const row of x.contract.cases){let reply;try{reply={data:await x.f.routes[row.route]({data:row.data})};}catch(error){reply={code:'functions/'+error.code};}x.contract.assertOutcome(row.id,reply);}
  const result=await x.controller.validate();assert.equal(result.applicationWrites,1);assert.equal(result.commits,2);
  x.contract.assertFinalSnapshots([...x.records].map(([path,data])=>({path,data})),v=>v instanceof x.Timestamp);
  assert.equal(x.lines.length,5);assert.equal(x.events.filter(v=>v==='model-rollback-request').length,2);
  x.close();assert.equal(x.descriptorCloses(),1);assert.equal(x.controller.diagnostic().unsafe,false);
});
