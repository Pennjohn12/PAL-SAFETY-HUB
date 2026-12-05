// SOURCE ONLY. Narrow existing Node subset revalidation, not P8 CLI readiness,
// a tree walk, runtime installation, supervisor retry or metadata observation.
import {createHash} from 'node:crypto';
export const P6_EXISTING_PRIVATE_NODE=Object.freeze({
  root:'/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be',
  node:'/home/jvpanettiere/.pal-p8-toolchain-node22-8f275be/tools/node/bin/node',
  version:'v22.23.2',bytes:124836408,
  sha256:'3517c2df0b2f8cd7f422b4b8450ef81c6889f08eb03e281d6de9079b15e6a327',
  manifestSha256:'2af96271e6049a508d39cb705926cced839812e5190d8f200c4a7e6133d26975'
});
export function inspectP6ExistingPrivateNode({runtime,io,hash}){
  let stage='HOST';
  const P=P6_EXISTING_PRIVATE_NODE,stop=()=>{throw 0;};
  try{
    if(runtime.platform!=='linux'||runtime.version!==P.version||runtime.execPath!==P.node||
      !Number.isSafeInteger(runtime.uid)||runtime.uid<=0)stop();
    const dirs=['/home','/home/jvpanettiere',P.root,P.root+'/tools',P.root+'/tools/node',P.root+'/tools/node/bin'];
    const verifyDirs=()=>dirs.map((path,i)=>{
      stage='DIR'+i;const s=io.lstatSync(path,{bigint:true});
      if(!s.isDirectory()||s.isSymbolicLink()||io.realpathSync(path)!==path||(s.mode&0o022n)!==0n||
        (i>=1&&s.uid!==BigInt(runtime.uid))||(i>=2&&(s.mode&0o7777n)!==0o700n))stop();
      return s;
    });
    const before=verifyDirs();
    const snapshot=(path,size,expected,mode,code)=>{
      stage=code+'_STAT';const a=io.lstatSync(path,{bigint:true});
      if(!a.isFile()||a.isSymbolicLink()||a.uid!==BigInt(runtime.uid)||(a.mode&0o7777n)!==mode||
        a.size<1n||a.size>BigInt(size)||io.realpathSync(path)!==path)stop();
      stage=code+'_READ';const value=io.readFileSync(path),b=io.lstatSync(path,{bigint:true});
      if(BigInt(value.byteLength)!==a.size||io.realpathSync(path)!==path)stop();
      for(const key of ['ino','dev','size','mtimeNs','ctimeNs','mode','uid'])if(a[key]!==b[key])stop();
      stage=code+'_CONTENT';if(expected(value)!==true)stop();
    };
    snapshot(P.root+'/STARTED','P8_PRIVATE_TOOLCHAIN_STARTED\n'.length,b=>b.toString()==='P8_PRIVATE_TOOLCHAIN_STARTED\n',0o600n,'STARTED');
    snapshot(P.root+'/RESULT','P8_PRIVATE_TOOLCHAIN_PASS\n'.length,b=>b.toString()==='P8_PRIVATE_TOOLCHAIN_PASS\n',0o600n,'RESULT');
    snapshot(P.root+'/manifest.json',200000,b=>hash(b)===P.manifestSha256,0o600n,'MANIFEST');
    snapshot(P.node,P.bytes,b=>b.byteLength===P.bytes&&hash(b)===P.sha256,0o700n,'NODE');
    const after=verifyDirs();stage='DIR_STABLE';
    for(let i=0;i<before.length;i++)for(const key of ['ino','dev','mode','uid'])if(before[i][key]!==after[i][key])stop();
    return Object.freeze({status:'NODE_SUBSET_VERIFIED_ONLY',stage:'COMPLETE',fullTreeVerified:false,workerLaunched:false,workflowAccepted:false});
  }catch{return Object.freeze({status:'DENIED',stage,fullTreeVerified:false,workerLaunched:false,workflowAccepted:false});}
}
export function buildP6ExistingPrivateNodeCheck(){
  const javascript=`(async()=>{try{
const fs=await import('node:fs'),{createHash}=await import('node:crypto');
const P6_EXISTING_PRIVATE_NODE=${JSON.stringify(P6_EXISTING_PRIVATE_NODE)};
if(process.argv.length!==1||Object.keys(process.env).some(k=>!['PWD','SHLVL','_'].includes(k)))throw 0;
const inspect=${inspectP6ExistingPrivateNode.toString()};
const result=inspect({runtime:{platform:process.platform,version:process.version,execPath:process.execPath,uid:process.getuid?.()},io:fs,hash:b=>createHash('sha256').update(b).digest('hex')});
const line='P6_EXISTING_PRIVATE_NODE_R01|'+JSON.stringify(result)+'|DONE';if(Buffer.byteLength(line)+1>512)throw 0;console.log(line);
if(result.status!=='NODE_SUBSET_VERIFIED_ONLY')process.exitCode=1;
}catch{console.log('P6_EXISTING_PRIVATE_NODE_R01|STOP|HOST|DONE');process.exitCode=1;}})();`;
  const node=P6_EXISTING_PRIVATE_NODE.node;
  const command='(if [ -z "${BASH_VERSION-}" ] || [ ! -f '+node+' ] || [ -L '+node+' ] || [ ! -O '+node+' ] || [ ! -x '+node+' ]; then printf "%s\\n" P6_EXISTING_PRIVATE_NODE_R01_STOP_SHELL; else exec -c '+node+' --input-type=module -e '+"'"+javascript.replaceAll("'","'\\''")+"'; fi)";
  return Object.freeze({javascript,command,commandBytes:Buffer.byteLength(command),commandSha256:createHash('sha256').update(command).digest('hex'),executionReady:false});
}
