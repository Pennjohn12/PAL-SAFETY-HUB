// RUNTIME SOURCE ONLY. Offline tests must parse UNLINKED, never import/evaluate.
// A future exact one-run approval and independently bounded supervisor are required.
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import {createHash} from 'node:crypto';
import {buildLoopbackDomSource} from './package8-loopback-dom-source.mjs';
import {createNodeLoopbackAdapter} from './package8-loopback-node-adapter-source.mjs';
import {createLoopbackListenerContract} from './package8-loopback-listener-contract.mjs';
const ROOT='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p8-loopback-dom-r02';
const NODE='C:\\Users\\JVPAN\\AppData\\Local\\PAL-Security-Tools\\node-v22.23.2\\node-v22.23.2-win-x64\\node.exe';
const FIXTURE='beb7327991063a7614e72a1f0cb62488a24818bbcd3e6db10539ff8c5f1850fb';
const hash=b=>createHash('sha256').update(b).digest('hex');
let contract=null,adapter=null,finished=false,claimed=false,authorized=false;const events=[];
function fixedWrite(name,body,cap){
  if(Buffer.byteLength(body)>cap)throw Error('DENIED');
  const file=fs.openSync(path.join(ROOT,name),'wx');
  try{fs.writeFileSync(file,body);fs.fsyncSync(file);}finally{fs.closeSync(file);}
}
function finish(){
  if(finished)return;finished=true;
  if(!authorized){process.exitCode=1;return;}
  try{
    const state=contract?.snapshot(),counts=adapter?.snapshot();
    const passed=state?.state==='CLOSED'&&state.shutdownVerified===true&&claimed&&counts?.requestCount===1&&counts.servedCount===1&&counts.unexpectedRequestCount===0;
    fixedWrite('server-receipt.json',JSON.stringify({status:passed?'SERVER_RESPONSE_AND_CLOSE_ONLY':'SERVER_FAILED',artifactSha256:FIXTURE,
      server:{claimCount:claimed?1:0,servedCount:counts?.servedCount??0,unexpectedRequestCount:counts?.unexpectedRequestCount??1,
        host:'127.0.0.1',port:41937,family:'IPv4',shutdownVerified:state?.shutdownVerified===true},events,
      limits:'NOT_INDEPENDENT_OS_SHUTDOWN_OR_BROWSER_ACCEPTANCE'}),8192);
    process.exitCode=passed?0:1;process.stdout.write(passed?'P8_LOOPBACK_SERVER_RESPONSE_CLOSED\n':'P8_LOOPBACK_SERVER_FAILED\n');
  }catch{process.exitCode=1;}
}
function fail(){try{contract?.abort();}catch{}queueMicrotask(finish);process.exitCode=1;}
process.on('uncaughtException',fail);process.on('unhandledRejection',fail);
try{
  if(process.argv.length!==4||process.argv[2]!=='--approved-loopback-dom-runtime'||process.argv[3]!=='CONTROL_ROOM')throw Error('DENIED');
  if(process.execPath!==NODE||hash(fs.readFileSync(NODE))!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')throw Error('DENIED');
  const root=fs.lstatSync(ROOT);if(!root.isDirectory()||root.isSymbolicLink()||fs.realpathSync(ROOT)!==ROOT)throw Error('DENIED');
  const marker=path.join(ROOT,'ATTEMPT_STARTED');const item=fs.lstatSync(marker);
  if(!item.isFile()||item.isSymbolicLink()||item.size!==30||fs.realpathSync(marker)!==marker||
    fs.readFileSync(marker,'utf8')!=='ONE_LOOPBACK_ATTEMPT_NO_RETRY\n')throw Error('DENIED');
  authorized=true;
  const artifact=buildLoopbackDomSource();if(artifact.manifest.htmlSha256!==FIXTURE||hash(artifact.html)!==FIXTURE)throw Error('DENIED');
  fixedWrite('fixture.html',artifact.html,262144);fixedWrite('source-manifest.json',JSON.stringify(artifact.manifest),65536);
  adapter=createNodeLoopbackAdapter({createServer:(options,handler)=>http.createServer(options,handler),onFailure:fail});
  const epoch=performance.now();
  contract=createLoopbackListenerContract({artifact,expectedSha256:FIXTURE,now:()=>Math.floor(performance.now()-epoch),createServer:adapter,
    setDeadline:(callback,ms)=>setTimeout(callback,ms),clearDeadline:timer=>clearTimeout(timer),
    claimAttempt:()=>{if(claimed)return false;claimed=true;return true;},record:label=>{
      if(!/^MODEL_[A-Z_]{1,64}$/.test(label)||events.length>=32)throw Error('DENIED');events.push(label);
      if(label==='MODEL_LISTENING')fixedWrite('listener-ready.json',JSON.stringify({artifactSha256:FIXTURE,host:'127.0.0.1',port:41937}),1024);
      if(label==='MODEL_SHUTDOWN_VERIFIED'||label==='MODEL_SHUTDOWN_UNVERIFIED')queueMicrotask(finish);
    }});
  if(!contract.startForModel())fail();
}catch{fail();}
