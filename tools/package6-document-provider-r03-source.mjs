// New inactive eleven-route qualification preparation; r02 evidence remains intact.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
const sha=v=>createHash('sha256').update(v).digest('hex'),deny=()=>{throw Error('P6_DOCUMENT_R03_SOURCE_DENIED');};
const PINS=Object.freeze({
  'package6-document-provider-r02-check.mjs':[18606,'e395bdf458c677d995152495c4599a0cdeb5ebe96e2efc0c979fec4691ddf4f3'],
  'package6-document-provider-r02-proof.ps1':[7988,'161e748369a9783961ea54af661176134889412dc47ddb1372d439db7c6eabe4'],
  'package6-document-provider-r02-run.ps1':[20420,'9e95cd68ec403e7a795b0b41a61f3720ae50cdcce6a5aa08b58f603ae84d2a2e']
});
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
const many=(s,a,b,n)=>{if(s.split(a).length!==n+1)return deny();return s.split(a).join(b);};
export function buildDocumentProviderR03(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
  const raw={};for(const [name,[bytes,pin]]of Object.entries(PINS)){const b=read(name);if(!Buffer.isBuffer(b)||b.length!==bytes||sha(b)!==pin)return deny();raw[name]=b.toString('utf8');}
  const bundle=buildDocumentInitiationSource(),bundleSha256=sha(JSON.stringify(bundle));
  let child=raw['package6-document-provider-r02-check.mjs'];
  child=once(child,"pal-p6-document-provider-sdk-r02';","pal-p6-document-provider-sdk-r03';");
  child=many(child,'buildDocumentServerSource','buildDocumentInitiationSource',3);
  child=once(child,'tools/package6-document-server-source.mjs','tools/package6-document-initiation-source.mjs');
  child=many(child,'qualifyDocumentNativeProviders','qualifyDocumentInitiationNativeProviders',2);
  child=once(child,'tools/package6-document-provider-qualifier.mjs','tools/package6-document-initiation-provider-qualifier.mjs');
  child=many(child,'53775129c016e203b667ec8a1a79bb94c1082a4b686cbcd26cdb01ba2b606fd1',bundleSha256,2);
  child=once(child,'NATIVE_BINDINGS_3|ROUTES_10|DISABLED_10','NATIVE_BINDINGS_3|ROUTES_11|DISABLED_11');
  let proof=once(raw['package6-document-provider-r02-proof.ps1'],"pal-p6-document-provider-sdk-r02'","pal-p6-document-provider-sdk-r03'");
  proof=once(proof,'# Fresh document r02 proposal:','# Fresh document r03 proposal:');
  let runner=raw['package6-document-provider-r02-run.ps1'];
  runner=once(runner,'tools\\package6-document-provider-r02-run.ps1','tools\\package6-document-provider-r03-run.ps1');
  runner=once(runner,"pal-p6-document-provider-sdk-r02'","pal-p6-document-provider-sdk-r03'");
  runner=many(runner,'package6-document-provider-r02-check.mjs','package6-document-provider-r03-check.mjs',2);
  runner=many(runner,'package6-document-provider-r02-proof.ps1','package6-document-provider-r03-proof.ps1',2);
  runner=once(runner,"18606 'e395bdf458c677d995152495c4599a0cdeb5ebe96e2efc0c979fec4691ddf4f3'",Buffer.byteLength(child)+" '"+sha(child)+"'");
  runner=many(runner,"7988 '161e748369a9783961ea54af661176134889412dc47ddb1372d439db7c6eabe4'",Buffer.byteLength(proof)+" '"+sha(proof)+"'",2);
  runner=once(runner,'ROUTES_10\\|DISABLED_10','ROUTES_11\\|DISABLED_11');
  runner=once(runner,'# Fresh proposed document r02 source budget','# Fresh proposed document r03 source budget');
  const names=['tools/package6-upload-initiation-source.mjs','tools/package6-document-initiation-source.mjs','tools/package6-document-initiation-provider-qualifier.mjs','tools/package6-document-provider-r03-source.mjs'];
  const extraPins=names.map(name=>{const bytes=fs.readFileSync(new URL('../'+name,import.meta.url));return{path:name,bytes:bytes.length,sha256:sha(bytes)};});
  runner=once(runner,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+extraPins.map(p=>"    Require-OwnedFile (Join-Path $repo '"+p.path.replaceAll('/','\\')+"') "+p.bytes+" '"+p.sha256+"'").join('\n')+'\n');
  return Object.freeze({child,proof,runner,manifest:Object.freeze({state:'PREPARED_NOT_APPROVED_NOT_EXECUTED',approved:false,executed:false,rootCreated:false,attemptMarkerCreated:false,
    root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r03',bundleSha256,files:bundle.manifest.files,routes:11,extraPins,basePins:PINS,
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),runnerBytes:Buffer.byteLength(runner),runnerSha256:sha(runner)})});
}
