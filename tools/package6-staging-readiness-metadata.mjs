// SOURCE PREPARATION ONLY until separately approved. Never calls an application
// endpoint. Four fixed Cloud Functions control-plane metadata GETs, no retries.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
export const P6_METADATA_TARGETS=Object.freeze(['getSensitivePayrollReviewV1','getSensitiveIntakeVaultV1','requestSensitiveIntakeDownloadV1','approveSensitiveFalsePositiveReviewV1']);
const PROJECT='pal-safety-hub-staging',ACCOUNT='jvpanettiere@gmail.com';
const BASE='projects/'+PROJECT+'/locations/us-central1/functions/';
const FIELDS='name,state,environment,updateTime,buildConfig(runtime,entryPoint),serviceConfig(serviceAccountEmail,revision,ingressSettings)';
const fail=code=>{throw Object.assign(Error('P6_METADATA_DENIED'),{safeCode:code});};
function text(value,max=512){if(typeof value!=='string'||value.length>max||/[\r\n\0]/.test(value))return fail('RESPONSE_SHAPE');return value;}
async function readBounded(response){
  if(!response.body||typeof response.body.getReader!=='function')return fail('RESPONSE_BODY');
  const reader=response.body.getReader();let bytes=0;const chunks=[];
  try{for(;;){const result=await reader.read();if(result.done)break;bytes+=result.value.byteLength;if(bytes>65536)return fail('RESPONSE_CAP');chunks.push(Buffer.from(result.value));}
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }finally{try{await reader.cancel();}catch{}reader.releaseLock();}
}
export async function collectP6ReadinessMetadata({token,request,signal,onAttempt=()=>{},onRecord=()=>{}}){
  if(typeof token!=='string'||!token||token.length>4096||/[\r\n\0]/.test(token)||typeof request!=='function'||!signal)return fail('SCOPE');
  const records=[];
  for(const target of P6_METADATA_TARGETS){
    if(signal.aborted)return fail('DEADLINE');
    const name=BASE+target,url='https://cloudfunctions.googleapis.com/v2/'+name+'?fields='+encodeURIComponent(FIELDS);
    onAttempt(target);if(signal.aborted)return fail('DEADLINE');
    const response=await request(url,{method:'GET',redirect:'error',signal,headers:{Authorization:'Bearer '+token,Accept:'application/json'}});
    if(response.status===404){try{await response.body?.cancel();}catch{}const row={target,state:'ABSENT'};onRecord(row);records.push(row);continue;}
    if(response.status!==200){try{await response.body?.cancel();}catch{}return fail('HTTP_'+String(response.status));}
    const data=await readBounded(response);if(data?.name!==name)return fail('RESOURCE_MISMATCH');
    const row={target,state:text(data.state,80)};
    if(data.environment!==undefined)row.environment=text(data.environment,80);
    if(data.updateTime!==undefined)row.updateTime=text(data.updateTime,80);
    for(const [section,fields]of [['buildConfig',['runtime','entryPoint']],['serviceConfig',['serviceAccountEmail','revision','ingressSettings']]]){
      if(data[section]!==undefined){if(!data[section]||typeof data[section]!=='object'||Array.isArray(data[section]))return fail('RESPONSE_SHAPE');
        row[section]={};for(const key of fields)if(data[section][key]!==undefined)row[section][key]=text(data[section][key]);
      }
    }
    onRecord(row);records.push(row);
  }
  return {version:1,project:PROJECT,metadataReads:records.length,records,scope:'CONTROL_PLANE_ONLY_NOT_IAM_SOURCE_OR_WORKFLOW_ACCEPTANCE'};
}
function writeNew(file,value){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,value);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let root,ownedRoot=false,token='';
  try{
    if(process.argv.length!==5||process.argv[2]!=='--approved-staging-metadata'||process.argv[3]!=='--executor=CONTROL_ROOM'||!/^--source-sha256=[a-f0-9]{64}$/.test(process.argv[4])||process.platform!=='linux'||!process.versions.node.startsWith('22.')||typeof process.getuid!=='function')fail('APPROVAL_OR_HOST');
    const ownFile=fileURLToPath(import.meta.url),pin=process.argv[4].split('=')[1];
    const checkPin=()=>{if(createHash('sha256').update(fs.readFileSync(ownFile)).digest('hex')!==pin)fail('SOURCE_PIN');};checkPin();
    for(const name of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'])if(process.env[name])fail('ENV_OVERRIDE');
    if(fs.realpathSync(os.tmpdir())!=='/tmp')fail('TEMP_ROOT');
    root='/tmp/pal-p6-staging-readiness-r01';if(fs.existsSync(root))fail('ROOT_EXISTS');fs.mkdirSync(root,{mode:0o700});
    const stat=fs.lstatSync(root);if(!stat.isDirectory()||stat.isSymbolicLink()||stat.uid!==process.getuid()||(stat.mode&0o777)!==0o700)fail('ROOT_OWNERSHIP');
    ownedRoot=true;
    writeNew(path.join(root,'RUN_STARTED'),JSON.stringify({attempt:1,pid:process.pid,startedAt:new Date().toISOString()})+'\n');
    writeNew(path.join(root,'tool.json'),JSON.stringify({node:process.version,nodeSha256:createHash('sha256').update(fs.readFileSync(process.execPath)).digest('hex'),sourceSha256:pin})+'\n');
    let sessionCommands=0;
    const command=args=>{
      const result=spawnSync('gcloud',args,{encoding:'utf8',timeout:5000,maxBuffer:4096,stdio:['ignore','pipe','pipe'],env:{PATH:process.env.PATH,HOME:process.env.HOME,CLOUDSDK_CORE_DISABLE_PROMPTS:'1',CLOUDSDK_CORE_DISABLE_USAGE_REPORTING:'1',CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK:'1',CLOUDSDK_CORE_DISABLE_FILE_LOGGING:'true',CLOUDSDK_CORE_LOG_HTTP:'false',CLOUDSDK_CORE_VERBOSITY:'none',CLOUDSDK_CORE_MAX_LOG_DAYS:'0'}});
      writeNew(path.join(root,'session-'+(++sessionCommands)+'.json'),JSON.stringify({pid:result.pid??null,status:result.status,failed:Boolean(result.error),signal:result.signal})+'\n');
      if(result.error||result.status!==0||result.signal||typeof result.stdout!=='string')fail('REQUEST_OR_PROCESS_FAILED');return result.stdout.trim();
    };
    if(command(['auth','list','--filter=status:ACTIVE','--format=value(account)'])!==ACCOUNT)fail('ACCOUNT');
    if(command(['config','get-value','project'])!==PROJECT)fail('PROJECT');
    // Built-in NONE has no configured properties: never inherit impersonation,
    // credential/token files, token-host, endpoint or logging overrides. The
    // account's existing credential store is still used and may be refreshed.
    // This creates no configuration and cannot log in or grant new authority.
    token=command(['auth','print-access-token','--account='+ACCOUNT,'--configuration=NONE']);
    const signal=AbortSignal.timeout(15000);
    let attempted=0,returned=0;
    const result=await collectP6ReadinessMetadata({token,signal,request:fetch,
      onAttempt:target=>writeNew(path.join(root,'attempt-'+(++attempted)+'.json'),JSON.stringify({target})+'\n'),
      onRecord:row=>writeNew(path.join(root,'record-'+(++returned)+'.json'),JSON.stringify(row)+'\n')});token='';checkPin();
    writeNew(path.join(root,'metadata.json'),JSON.stringify(result,null,2)+'\n');
    writeNew(path.join(root,'result.json'),JSON.stringify({status:'PASS',metadataReads:result.metadataReads})+'\n');
    console.log('P6_STAGING_METADATA_PASS|FOUR_METADATA_READS|EVIDENCE_PRESERVED');
  }catch(error){
    token='';const code=/^(APPROVAL_OR_HOST|SOURCE_PIN|ENV_OVERRIDE|TEMP_ROOT|ROOT_EXISTS|ROOT_OWNERSHIP|ACCOUNT|PROJECT|SCOPE|DEADLINE|RESPONSE_BODY|RESPONSE_CAP|RESPONSE_SHAPE|RESOURCE_MISMATCH|HTTP_[0-9]{3})$/.test(error?.safeCode||'')?error.safeCode:'REQUEST_OR_PROCESS_FAILED';
    if(ownedRoot)try{writeNew(path.join(root,'failure.json'),JSON.stringify({status:'FAIL',code})+'\n');}catch{}
    console.log('P6_STAGING_METADATA_FAIL|'+code);process.exitCode=1;
  }
}
