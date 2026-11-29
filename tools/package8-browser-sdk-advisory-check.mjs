// PREPARATION ONLY until exact approval: one registry advisory POST, no install,
// manager, tarball, SDK import, cloud credential, retry or redirect.
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {LOCK_SHA} from './package8-browser-sdk-inventory.mjs';
const hash=body=>createHash('sha256').update(body).digest('hex');
const denied=(reason='CHECK_DENIED')=>{throw Object.assign(Error('P8_BROWSER_ADVISORY_CHECK_DENIED'),{advisoryReason:reason});};
const severities=['info','low','moderate','high','critical'];
export function contentTypeClass(value){
  if(value===undefined||value==='')return 'MISSING';
  if(typeof value!=='string'||value.length>256||/[\r\n\0]/.test(value))return 'INVALID';
  const media=value.split(';',1)[0].trim().toLowerCase();
  if(media==='application/json')return 'JSON';
  if(/^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(media))return 'JSON_SUFFIX';
  if(media==='text/html')return 'HTML';
  if(media==='text/plain')return 'TEXT';
  return 'OTHER';
}
export function networkReason(error){
  try{
    const code=Object.getOwnPropertyDescriptor(error,'code');
    const allowed=['ENOTFOUND','EAI_AGAIN','ECONNRESET','ECONNREFUSED','ETIMEDOUT','CERT_HAS_EXPIRED',
      'UNABLE_TO_GET_ISSUER_CERT_LOCALLY','UNABLE_TO_VERIFY_LEAF_SIGNATURE','SELF_SIGNED_CERT_IN_CHAIN',
      'DEPTH_ZERO_SELF_SIGNED_CERT','ERR_TLS_CERT_ALTNAME_INVALID'];
    return code&&Object.hasOwn(code,'value')&&allowed.includes(code.value)?'NETWORK_'+code.value:'NETWORK_OTHER';
  }catch{return 'NETWORK_OTHER';}
}
export function failureSummary(stage,error){
  const stages=['ARGUMENTS','ENVIRONMENT','NODE_PIN','LOCK_GRAPH','REQUEST','RESPONSE'];
  const fixed=['REQUEST_TIMEOUT','HTTP_STATUS','CONTENT_TYPE','RESPONSE_ABORTED','RESPONSE_TOO_LARGE','NETWORK_OTHER',
    'RESPONSE_SIZE','RESPONSE_JSON','RESPONSE_SHAPE','RESPONSE_PACKAGE','RESPONSE_ADVISORY','RESPONSE_DUPLICATE',
    ...['ENOTFOUND','EAI_AGAIN','ECONNRESET','ECONNREFUSED','ETIMEDOUT','CERT_HAS_EXPIRED',
      'UNABLE_TO_GET_ISSUER_CERT_LOCALLY','UNABLE_TO_VERIFY_LEAF_SIGNATURE','SELF_SIGNED_CERT_IN_CHAIN',
      'DEPTH_ZERO_SELF_SIGNED_CERT','ERR_TLS_CERT_ALTNAME_INVALID'].map(code=>'NETWORK_'+code)];
  let reason='CHECK_DENIED';
  try{const field=Object.getOwnPropertyDescriptor(error,'advisoryReason');
    if(field&&Object.hasOwn(field,'value')&&fixed.includes(field.value))reason=field.value;}catch{}
  const result={status:'ADVISORY_CHECK_DENIED',stage:stages.includes(stage)?stage:'ARGUMENTS',reason};
  try{
    const status=Object.getOwnPropertyDescriptor(error,'advisoryHttpStatus');
    if(status&&Object.hasOwn(status,'value')&&Number.isInteger(status.value)&&status.value>=100&&status.value<=599)
      result.httpStatus=status.value;
    const type=Object.getOwnPropertyDescriptor(error,'advisoryContentTypeClass');
    if(type&&Object.hasOwn(type,'value')&&['MISSING','INVALID','JSON','JSON_SUFFIX','HTML','TEXT','OTHER'].includes(type.value))
      result.contentTypeClass=type.value;
  }catch{}
  return result;
}
export function parsePackageSection(section){
  const graph=Object.create(null);let versions=0;
  for(const line of section.split(/\r?\n/)){
    if(!line||line.startsWith('    '))continue;
    const row=/^  (?:'([^']+)'|([^'\s][^\s]*)):$/.exec(line);
    if(!row)denied();
    const match=/^(@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*)@([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(row[1]??row[2]);
    if(!match||++versions>500)denied();
    const [,name,version]=match;graph[name]??=[];
    if(graph[name].includes(version))denied();graph[name].push(version);
  }
  if(!versions)denied();
  return Object.fromEntries(Object.keys(graph).sort().map(name=>[name,graph[name].sort()]));
}
export function lockedGraph(body){
  if(!Buffer.isBuffer(body)||hash(body)!==LOCK_SHA)denied();
  const text=body.toString('utf8'),start=text.indexOf('\npackages:\n'),end=text.indexOf('\nsnapshots:\n');
  if(start<0||end<=start)denied();
  return parsePackageSection(text.slice(start+'\npackages:\n'.length,end));
}
export function summarizeAdvisories(body,graph){
  if(!Buffer.isBuffer(body)||body.length>2097152)denied('RESPONSE_SIZE');
  let data;try{data=JSON.parse(body.toString('utf8'));}catch{denied('RESPONSE_JSON');}
  if(!data||Array.isArray(data)||typeof data!=='object')denied('RESPONSE_SHAPE');
  const findings=[],counts=Object.fromEntries(severities.map(s=>[s,0]));
  for(const name of Object.keys(data).sort()){
    if(!Object.hasOwn(graph,name))denied('RESPONSE_PACKAGE');
    if(!Array.isArray(data[name])||data[name].length>1000)denied('RESPONSE_SHAPE');
    const seen=new Set();
    for(const item of data[name]){
      // npm's bulk response binds package identity via the outer key. Pinned
      // pnpm normalizes module_name from that key, not a required item.name.
      // If a name is supplied, reject disagreement rather than rebind identity.
      if(!item||typeof item!=='object'||Array.isArray(item)||(Object.hasOwn(item,'name')&&item.name!==name)||!Number.isSafeInteger(item.id)||item.id<1
        ||!severities.includes(item.severity)||typeof item.vulnerable_versions!=='string'
        ||!item.vulnerable_versions||item.vulnerable_versions.length>4096)denied('RESPONSE_ADVISORY');
      if(seen.has(item.id))denied('RESPONSE_DUPLICATE');
      seen.add(item.id);counts[item.severity]++;findings.push({packageName:name,id:item.id,severity:item.severity});
      if(findings.length>2000)denied('RESPONSE_SIZE');
    }
  }
  findings.sort((a,b)=>a.packageName.localeCompare(b.packageName,'en')||a.id-b.id);
  return {status:findings.length?'ADVISORIES_REPORTED_EXECUTION_STILL_BLOCKED':'NO_REPORTED_ADVISORIES_NOT_SOURCE_PROVENANCE',
    lockSha256:LOCK_SHA,requestSha256:hash(JSON.stringify(graph)),responseSha256:hash(body),
    packageNames:Object.keys(graph).length,packageVersions:Object.values(graph).reduce((n,v)=>n+v.length,0),counts,findings};
}
export function requestAdvisories(graph,transport=https.request,clock={set:setTimeout,clear:clearTimeout}){
  const payload=Buffer.from(JSON.stringify(graph));if(payload.length>65536)denied();
  return new Promise((resolve,reject)=>{
    let request,timer,settled=false,httpStatus=null,typeClass=null;const chunks=[];let bytes=0;
    const finish=(reason,body)=>{if(settled)return;settled=true;clock.clear(timer);
      if(reason){request?.destroy();reject(Object.assign(Error('P8_BROWSER_ADVISORY_CHECK_DENIED'),
        {advisoryReason:reason,advisoryHttpStatus:httpStatus,advisoryContentTypeClass:typeClass}));}else resolve(body);};
    timer=clock.set(()=>finish('REQUEST_TIMEOUT'),30000);
    try{
      request=transport({protocol:'https:',hostname:'registry.npmjs.org',port:443,
        path:'/-/npm/v1/security/advisories/bulk',method:'POST',agent:false,rejectUnauthorized:true,
        headers:{'content-type':'application/json','accept':'application/json','content-length':payload.length,
          'user-agent':'PAL-P8-locked-browser-advisory-check'}},response=>{
        httpStatus=response.statusCode;typeClass=contentTypeClass(response.headers?.['content-type']);
        response.on('error',error=>finish(networkReason(error)));response.on('aborted',()=>finish('RESPONSE_ABORTED'));
        // Pinned pnpm11.19 audit source validates HTTP200 + parsed bulk JSON,
        // not a mandatory response Content-Type. A missing header is not a
        // vulnerability clearance: CLI still parses/validates the entire body.
        // Explicit non-JSON formats remain denied; no HTML/vendor-type fallback.
        if(response.statusCode!==200||!['JSON','MISSING'].includes(typeClass)){
          response.resume();finish(response.statusCode!==200?'HTTP_STATUS':'CONTENT_TYPE');return;
        }
        response.on('data',chunk=>{bytes+=chunk.length;if(bytes>2097152){finish('RESPONSE_TOO_LARGE');return;}chunks.push(chunk);});
        response.on('end',()=>finish(false,Buffer.concat(chunks)));
      });
      request.on('error',error=>finish(networkReason(error)));request.end(payload);
    }catch(error){finish(networkReason(error));}
  });
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='ARGUMENTS';
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-advisory-read')denied();
    stage='ENVIRONMENT';
    for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NPM_TOKEN','NODE_AUTH_TOKEN'])
      if(process.env[key])denied();
    stage='NODE_PIN';const node=fs.readFileSync(process.execPath);
    if(process.version!=='v22.23.2'||node.length!==86997320||hash(node)!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')denied();
    stage='LOCK_GRAPH';const graph=lockedGraph(fs.readFileSync(new URL('../tests/security-emulator/pnpm-lock.yaml',import.meta.url)));
    const requestBody=JSON.stringify(graph);
    if(Object.keys(graph).length!==86||Buffer.byteLength(requestBody)!==2716
      ||hash(requestBody)!=='5d32d523816474d7c183fbd44ecd23e9939fc35e361a9ab6f1ea3ab42d5bb1d0')denied();
    stage='REQUEST';const body=await requestAdvisories(graph);stage='RESPONSE';
    console.log(JSON.stringify(summarizeAdvisories(body,graph)));
  }catch(error){console.log(JSON.stringify(failureSummary(stage,error)));process.exitCode=1;}
}
