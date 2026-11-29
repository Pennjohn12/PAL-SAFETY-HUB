// SOURCE-ONLY public artifact capture; NOT install, import, advisory audit or
// runtime qualification. No credentials, app/API/data request or SDK execution.
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
export const PUBLIC_SDK_URLS=Object.freeze(['app','auth','firestore','functions','storage']
  .map(name=>'https://www.gstatic.com/firebasejs/10.12.0/firebase-'+name+'.js'));
const REPO=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
export const PUBLIC_SDK_ROOT=path.join(REPO,'output','package8-public-sdk10-source-r01');
const LIMIT=4194304,TIMEOUT=15000;
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const fail=()=>{throw Error('PUBLIC_SDK_SOURCE_CAPTURE_FAILED');};
const deniedEnv=['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY',
  'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy','SSL_CERT_FILE','SSL_CERT_DIR',
  'GOOGLE_APPLICATION_CREDENTIALS','CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE','GOOGLE_OAUTH_ACCESS_TOKEN','FIREBASE_TOKEN','NPM_TOKEN','NODE_AUTH_TOKEN'];
export function inspectPublicSdkSource(value){
  if(!Buffer.isBuffer(value)||value.length<40||value.length>LIMIT)return fail();
  let source;try{source=new TextDecoder('utf-8',{fatal:true}).decode(value);}catch{return fail();}
  if(source.includes('\0'))return fail();
  // These are public source references, NOT resolved/executed dependencies.
  const imports=[...source.matchAll(/\bfrom\s*["']([^"']+)["']|\bimport\s*["']([^"']+)["']/g)].map(m=>m[1]||m[2]);
  if(imports.length>32||imports.some(s=>s.length>512))return fail();
  return {bytes:value.length,sha256:sha(value),staticImports:[...new Set(imports)].sort(),
    dynamicImportObserved:/\bimport\s*\(/.test(source)};
}
export function publicSdkRequest(url,transport=https){
  if(!PUBLIC_SDK_URLS.includes(url))return Promise.reject(Error('PUBLIC_SDK_SOURCE_CAPTURE_FAILED'));
  return new Promise((resolve,reject)=>{
    let request,timer,done=false;
    const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);if(error)reject(Error('PUBLIC_SDK_SOURCE_CAPTURE_FAILED'));else resolve(value);};
    timer=setTimeout(()=>{finish(true);request?.destroy();},TIMEOUT);
    try{
      request=transport.get(url,{agent:false,rejectUnauthorized:true,headers:{Accept:'application/javascript, text/javascript','Accept-Encoding':'identity'}},response=>{
        const type=String(response.headers['content-type']||'').split(';')[0].trim().toLowerCase();
        const declared=response.headers['content-length'];
        if(response.statusCode!==200||!['application/javascript','text/javascript','application/x-javascript'].includes(type)||
          (declared!==undefined&&(!/^\d+$/.test(String(declared))||Number(declared)>LIMIT))){finish(true);response.destroy();request?.destroy();return;}
        const chunks=[];let size=0;
        response.on('data',chunk=>{if(done)return;size+=chunk.length;if(size>LIMIT){finish(true);response.destroy();request?.destroy();return;}chunks.push(Buffer.from(chunk));});
        response.on('end',()=>{if(declared!==undefined&&size!==Number(declared))finish(true);else finish(false,Buffer.concat(chunks));});
        response.on('error',()=>finish(true));response.on('aborted',()=>finish(true));
      });
      request.on('error',()=>finish(true));
    }catch{finish(true);request?.destroy();}
  });
}
export async function capturePublicSdkSources({approved=false,env=process.env,io=fs,request=publicSdkRequest}={}){
  // Guard MUST precede all filesystem inspection and any request.
  if(approved!==true||deniedEnv.some(k=>env[k]))return fail();
  const parent=path.dirname(PUBLIC_SDK_ROOT);
  if(io.realpathSync(REPO)!==REPO||io.realpathSync(parent)!==parent||io.existsSync(PUBLIC_SDK_ROOT))return fail();
  io.mkdirSync(PUBLIC_SDK_ROOT,{mode:0o700});
  if(io.lstatSync(PUBLIC_SDK_ROOT).isSymbolicLink()||!io.lstatSync(PUBLIC_SDK_ROOT).isDirectory())return fail();
  // PUBLIC untrusted source/evidence, not a private SDK execution workspace.
  // Windows inherited ACLs are NOT attested; no future executable trust inferred.
  io.writeFileSync(path.join(PUBLIC_SDK_ROOT,'STARTED'),'SOURCE_ONLY_ONE_ATTEMPT_NO_RETRY\n',{flag:'wx'});
  const files=[];
  for(const url of PUBLIC_SDK_URLS){
    const bytes=await request(url),metadata=inspectPublicSdkSource(bytes),name=path.posix.basename(new URL(url).pathname);
    const target=path.join(PUBLIC_SDK_ROOT,name);io.writeFileSync(target,bytes,{flag:'wx'});
    if(sha(io.readFileSync(target))!==metadata.sha256)return fail();
    files.push({file:name,url,...metadata});
  }
  const manifest={status:'PUBLIC_SDK_SOURCE_ONLY_NOT_AUDIT_OR_RUNTIME',version:'10.12.0',requests:5,
    perRequestTimeoutMs:TIMEOUT,maxBytesPerFile:LIMIT,redirects:0,retries:0,files};
  io.writeFileSync(path.join(PUBLIC_SDK_ROOT,'manifest.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});
  return manifest;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let ok=false,deadline;
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-public-source-r01')fail();
    deadline=setTimeout(()=>{console.log('P8_PUBLIC_SDK_SOURCE_CAPTURE_FAIL|NO_RETRY|EVIDENCE_PRESERVED');process.exit(1);},90000);
    await capturePublicSdkSources({approved:true});ok=true;
  }catch{}
  clearTimeout(deadline);
  console.log(ok?'P8_PUBLIC_SDK_SOURCE_CAPTURE_PASS|FIVE_PUBLIC_FILES|NOT_AUDIT_OR_RUNTIME':'P8_PUBLIC_SDK_SOURCE_CAPTURE_FAIL|NO_RETRY|EVIDENCE_PRESERVED');
  // Only this process; close any residual failed DNS/socket work. No child launch.
  process.exit(ok?0:1);
}
