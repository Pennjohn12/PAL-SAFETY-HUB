// Historical ALIGN-R05 reproduction only; its one-run approval is consumed.
// This module uses built-ins and retained source/data. It
// never invokes a shell, credentials, transport, package manager or SDK.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {buildTargetedUploadBuildRecipe} from './package6-targeted-upload-build-recipe.mjs';
import {buildTargetedUploadSourceArchive} from './package6-targeted-upload-source-archive.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
function crc32c(bytes){
  let value=0xffffffff;
  for(const byte of bytes){value^=byte;for(let i=0;i<8;i++)value=(value>>>1)^((value&1)?0x82f63b78:0);}
  const out=Buffer.alloc(4);out.writeUInt32BE((value^0xffffffff)>>>0);return out.toString('base64');
}
export function prepareTargetedUploadBuildSupervisor(){
  const recipe=buildTargetedUploadBuildRecipe(),{archive}=buildTargetedUploadSourceArchive();
  if(archive.length!==54751||sha(archive)!==recipe.source.sha256)throw Error('P6_BUILD_SOURCE_MISMATCH');
  const root='/home/jvpanettiere/.pal-align-r05';
  const source={bucket:'gcf-v2-sources-353920863212-us-central1',
    object:`pal-p6-targeted-upload-build-r01/source/align-r05-${recipe.source.sha256}.tar.gz`,
    bytes:archive.length,sha256:sha(archive),sha256Base64:createHash('sha256').update(archive).digest('base64'),
    md5Hash:createHash('md5').update(archive).digest('base64'),crc32c:crc32c(archive)};
  // Preserve the exact failed R05 body for evidence reproduction. The current
  // recipe omits images[] to prevent duplicate publication. Do not regenerate
  // a changed configuration under R05's consumed identity or approval.
  const {steps,...remaining}=recipe.configuration.value;
  const configuration={steps,images:[recipe.resources.image],...remaining,
    tags:['pal-align-r05',`source-${source.sha256.slice(0,16)}`]};
  const config=Buffer.from(JSON.stringify(configuration,null,2)+'\n');
  if(sha(config)!=='52c7e4b3a0e9c6b2639832b30f6d416d49984f769a6b0d37cb37313939b7a49c')
    throw Error('P6_HISTORICAL_R05_CONFIG_CHANGED');
  const plan={id:'ALIGN-R05',root,account:'jvpanettiere@gmail.com',project:'pal-safety-hub-staging',projectNumber:'353920863212',region:'us-central1',
    source,image:recipe.resources.image,configSha256:sha(config),configBytes:config.length,
    overallSeconds:1800,requestSeconds:45,normalPolls:50,pollSeconds:25,closurePolls:6,
    responseBytes:262144,evidenceBytes:25165824,networkRequests:62,createCalls:1,uploadCalls:1,cancelCalls:1};
  const template=readFileSync(new URL('./package6-targeted-upload-build-supervisor.sh',import.meta.url),'utf8');
  const marker='__PAL_BUILD_PLAN_BASE64__';
  if(template.split(marker).length!==2)throw Error('P6_BUILD_TEMPLATE_MISMATCH');
  const script=Buffer.from(template.replace(marker,Buffer.from(JSON.stringify(plan)).toString('base64')).replaceAll('\r\n','\n'));
  const files=[
      {name:'source.tar.gz',bytes:archive,sha256:sha(archive)},
      {name:'build.json',bytes:config,sha256:sha(config)},
      {name:'candidate-build.sh',bytes:script,sha256:sha(script)},
      {name:'offline-check.sh',bytes:readFileSync(new URL('./package6-targeted-upload-build-supervisor-offline.sh',import.meta.url))}
    ].map(f=>({...f,sha256:f.sha256??sha(f.bytes)}));
  // Literal base64 only; no interpolation of source into shell syntax. Preserve
  // encoded transfer files as evidence. No archive extraction on Cloud Shell.
  const transfer=[`test \"$(id -un)\" = jvpanettiere && test ! -e '${root}' && test ! -L '${root}' && mkdir -m 700 -- '${root}'`];
  for(const f of files){
    if(!/^[a-z.-]+$/.test(f.name))throw Error('P6_BUILD_FILENAME');
    const encoded=f.bytes.toString('base64'),target=`${root}/${f.name}`;
    // A duplicated chunk cannot pass the final byte/hash admission.
    transfer.push(`test ! -e '${target}.b64' && test ! -L '${target}.b64' && : > '${target}.b64'`);
    for(let at=0;at<encoded.length;at+=6000)transfer.push(`printf '%s' '${encoded.slice(at,at+6000)}' >> '${target}.b64'`);
    transfer.push(`base64 -d '${target}.b64' > '${target}' && test \"$(wc -c < '${target}')\" = '${f.bytes.length}' && test \"$(sha256sum '${target}' | cut -d ' ' -f1)\" = '${f.sha256}'`);
  }
  return {state:'HISTORICAL_R05_CONSUMED_NOT_EXECUTABLE',executionApproved:false,
    historicalApprovalConsumed:true,executionReady:false,deploymentReady:false,
    plan,configuration,files,transferCommands:[],qualificationInvocation:null,buildInvocation:null,
    historicalTransferCommands:transfer.map(line=>`(set +x; umask 077; set -o noclobber; ${line})`),
    historicalQualificationInvocation:`(cd '${root}' && env -u BASH_ENV -u ENV timeout --signal=TERM --kill-after=5 90 bash --noprofile --norc '${root}/offline-check.sh' --offline-only)`,
    historicalBuildInvocation:`(cd '${root}' && env -u BASH_ENV -u ENV bash --noprofile --norc '${root}/candidate-build.sh' --approve-align-r05)`};
}
