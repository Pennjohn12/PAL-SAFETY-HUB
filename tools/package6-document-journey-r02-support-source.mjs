// Source-only exact R01 derivations. No private root created or native IO run.
import fs from 'node:fs';import {createHash} from 'node:crypto';
const pins={
 'package6-document-journey-actor-io.mjs':'d48c2b021071167d8a0ad8173728cf226b139908e135beedfd744a396fcb280d',
 'package6-document-journey-native-journal-io.mjs':'d2f8f0157d89e4e39eaf4eaff88bb83d52c361183ab3c99f95fd8be65a016460',
 'package6-document-journey-native-direct-runner.mjs':'4275434ac6ab2db59276f1b4b18b0802c1addec9eec10b258b5fa318663b6ad0'};
const sha=v=>createHash('sha256').update(v).digest('hex');
function once(s,a,b){if(s.split(a).length!==2)throw Error('P6_R02_SUPPORT_SOURCE');return s.replace(a,()=>b);}
export function buildDocumentJourneyR02SupportSource(){
 const files={};for(const[name,hash]of Object.entries(pins)){const bytes=fs.readFileSync(new URL('./'+name,import.meta.url));if(sha(bytes)!==hash)throw Error('P6_R02_SUPPORT_PIN');let s=bytes.toString('utf8');
  if(name.endsWith('-io.mjs'))s=once(s,'pal-p6-document-journey-runtime-r01','pal-p6-document-journey-runtime-r02');
  else{
   // Preserve all fixed modeled source pins and link from the original tools
   // directory, not the generated candidate directory.
   s=s.replaceAll('import.meta.url',JSON.stringify(new URL('./'+name,import.meta.url).href));
   s=once(s,'fixture:f,assertScope,loadDocumentHost})','fixture:f,assertScope,loadDocumentHost,reportPhase=()=>{}})');
   s=once(s,' assert.equal(usedRuntimes.has(runtime),false);'," reportPhase('FLOW_START');\n assert.equal(usedRuntimes.has(runtime),false);");
   s=once(s,'const denied=async(name,action,code)=>{health();','const denied=async(name,action,code)=>{reportPhase(name);health();');
   s=once(s,'const step=async(name,fn)=>{health();','const step=async(name,fn)=>{reportPhase(name);health();');
   s=once(s,'const result=await runtime.validate();',"reportPhase('VALIDATING');const result=await runtime.validate();reportPhase('VALIDATED');");
  }files[name]=s;
 }
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({inputPins:Object.freeze(pins),files:Object.freeze(Object.entries(files).map(([name,s])=>({name,bytes:Buffer.byteLength(s),sha256:sha(s)}))),nativeQualified:false,executionReady:false})});
}
