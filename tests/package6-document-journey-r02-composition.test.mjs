// Reuse one pinned modeled construction, replacing its factory/controller/runner
// graph with actual R02 generated sources. No SDK or native transport execution.
import fs from 'node:fs';import assert from 'node:assert/strict';import {createHash} from 'node:crypto';
const original=new URL('./package6-document-journey-native-controller-composition.test.mjs',import.meta.url),bytes=fs.readFileSync(original);
assert.equal(createHash('sha256').update(bytes).digest('hex'),'cc211c642a79eba1c5286439489a6e64c8ede0012a36899639f0b371845a3adb');
let s=bytes.toString('utf8');
function once(a,b){assert.equal(s.split(a).length,2);s=s.replace(a,()=>b);}
once("import {buildDocumentJourneyNativeHostFactoriesSource} from '../tools/package6-document-journey-native-host-factories-source.mjs';","import {prepareJourneyLocalGeneratedR02} from '../tools/package6-document-journey-runtime-local-scope-r02.mjs';");
once('const built=buildDocumentJourneyNativeHostFactoriesSource()', 'const built=prepareJourneyLocalGeneratedR02({startedAtMs:1000})');
// Generated assembly already has absolute external imports; link only siblings.
const a=s.indexOf('function link(name)'),b=s.indexOf('const factoryUrl=',a);assert.ok(a>=0&&b>a);
s=s.slice(0,a)+`function link(name){if(urls.has(name))return urls.get(name);const source=built.files[name].replace(/from (['"])([^'"]+)\\1/g,(all,q,spec)=>spec.startsWith('./')&&built.files[spec.slice(2)]?'from '+JSON.stringify(link(spec.slice(2))):all);const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;}\n`+s.slice(b);
once("import {runDocumentJourneyDirectHandlers,createDocumentJourneyModeledPorts} from '../tools/package6-document-journey-native-direct-runner.mjs';",'');
once('const factoryUrl=link(built.manifest.factoryEntry);',"const factoryUrl=link(built.manifest.factoryEntry),controllerUrl=link('package6-document-journey-native-controller.mjs');const {runDocumentJourneyDirectHandlers,createDocumentJourneyModeledPorts}=await import(link('package6-document-journey-native-direct-runner.mjs'));");
once("${new URL('../tools/package6-document-journey-native-controller.mjs',import.meta.url).href}",'${controllerUrl}');
s=s.replaceAll("',import.meta.url);'","'__KEEP_IMPORT_META_NEEDLE__'");
s=s.replaceAll('import.meta.url',JSON.stringify(original.href)).replaceAll("'__KEEP_IMPORT_META_NEEDLE__'","',import.meta.url);'").replace(/from '([^']+)'/g,(all,spec)=>spec.startsWith('.')?`from '${new URL(spec,original).href}'`:all);
s=s.replace('new controller drives actual current-lock13stage','R02 generated controller drives actual current-lock13stage').replace('direct model ports remap','R02 generated direct model ports remap');
await import('data:text/javascript;base64,'+Buffer.from(s).toString('base64')).catch(e=>{e.stack=e.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated]');throw e;});
