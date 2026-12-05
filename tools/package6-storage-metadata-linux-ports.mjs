// INACTIVE native adapter SOURCE. Import constructs no worker/timer/credential.
// No entry point or runnable manifest supplied here. Future use requires exact
// worker/tool/source pins and a separately approved private root and execution.
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawn} from 'node:child_process';
import {performance} from 'node:perf_hooks';
export const P6_METADATA_LINUX_NODE=Object.freeze({
  path:'/usr/local/nvm/versions/node/v26.13.0/bin/node',bytes:150319296,
  sha256:'0adde40d1b7dfa57c8bc83cbc319758c3ec6ebba21363bb2fa752ea6b267ad1b',
  observedOnly:true,adopted:false
});
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-r01';
const WORKER=ROOT+'/worker.mjs';
function deny(){throw Error('P6_METADATA_NATIVE_GUARD');}
export function canP6ObserveAbsentGroup(identityCaptured,groupEstablished,leaderExited,groupMissing){
  return identityCaptured===true&&groupEstablished===true&&leaderExited===true&&groupMissing===true;
}
export function disposeP6OwnedPipes(stdout,stderr){
  let failed=false;for(const pipe of [stdout,stderr]){try{pipe.destroy();}catch{failed=true;}}
  if(failed)deny();
}
export function parseP6LinuxProcStart(text,pid,uid){
  if(typeof text!=='string'||text.length>8192||!Number.isSafeInteger(pid)||pid<1||!Number.isSafeInteger(uid)||uid<0)deny();
  const close=text.lastIndexOf(')');if(!text.startsWith(pid+' (')||close<0)deny();
  const fields=text.slice(close+2).trim().split(/\s+/);
  if(fields.length<20||!/^\d+$/.test(fields[19])||!/^\d+$/.test(fields[2])||!/^\d+$/.test(fields[3]))deny();
  return Object.freeze({pid,uid,pgrp:Number(fields[2]),session:Number(fields[3]),start:fields[19]});
}
export function parseP6LinuxProcIdentity(text,pid,uid){
  const identity=parseP6LinuxProcStart(text,pid,uid);
  if(identity.pgrp!==pid||identity.session!==pid)deny();return identity;
}
export function createP6MetadataLinuxPorts(manifest){
  // manifest is trusted reviewed input, NOT authority from a browser/request.
  // Required worker pin is intentionally absent from current repository: no
  // invocation can be prepared until credential-worker source is completed.
  const uid=process.getuid?.();let used=false,child,identity,ownedHandle,interrupt,marker=false,leaderExited=false,groupEstablished=false;
  function preflight(){
    if(process.platform!=='linux'||process.version!=='v26.13.0'||process.execPath!==P6_METADATA_LINUX_NODE.path||
      !Number.isSafeInteger(uid)||uid===0||!manifest||Object.getPrototypeOf(manifest)!==Object.prototype||
      Object.keys(manifest).length!==2||manifest.root!==ROOT||!Array.isArray(manifest.files)||manifest.files.length!==3)deny();
    for(const dir of ['/home','/home/jvpanettiere',ROOT]){const s=fs.lstatSync(dir);if(!s.isDirectory()||s.isSymbolicLink()||(s.mode&0o022)!==0)deny();}
    const root=fs.lstatSync(ROOT);if(root.uid!==uid||(root.mode&0o077)!==0)deny();
    const expected=[WORKER,ROOT+'/collector.mjs',ROOT+'/worker-contract.mjs'];
    for(let index=0;index<expected.length;index++){
      const pin=manifest.files[index];if(!pin||Object.getPrototypeOf(pin)!==Object.prototype||Object.keys(pin).length!==3||
        pin.path!==expected[index]||!Number.isSafeInteger(pin.bytes)||pin.bytes<1||pin.bytes>65536||!/^\w{64}$/.test(pin.sha256)||!/^[a-f0-9]{64}$/.test(pin.sha256))deny();
      snapshot(pin,uid);
    }
    snapshot(P6_METADATA_LINUX_NODE,undefined);
    return true;
  }
  function requireOwned(handle){
    if(handle!==ownedHandle||!identity||!child||child.pid!==identity.pid)deny();
    const dir='/proc/'+identity.pid,s=fs.statSync(dir),current=parseP6LinuxProcIdentity(fs.readFileSync(dir+'/stat','utf8'),identity.pid,s.uid);
    if(current.start!==identity.start||current.uid!==uid||fs.realpathSync(dir+'/exe')!==P6_METADATA_LINUX_NODE.path)deny();
  }
  return Object.freeze({preflight,now:()=>performance.now(),
    launch(events){
      if(used)deny();used=true;preflight();
      writeNew(ROOT+'/ATTEMPT_CONSUMED.json',JSON.stringify({version:1,attempt:'r01',scope:'TWO_METADATA_GETS_ONLY',retry:false})+'\n');marker=true;
      // No shell, stdin credential channel, user arguments, inherited token env,
      // app init or automatic retry. Future worker owns its credential memory.
      child=spawn(P6_METADATA_LINUX_NODE.path,[WORKER],{cwd:ROOT,detached:true,windowsHide:true,
        env:{HOME:'/home/jvpanettiere',PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},stdio:['ignore','pipe','pipe']});
      // Publish exact resource immediately, BEFORE fallible listener/identity IO.
      ownedHandle=Object.freeze({pid:child.pid});events.owned(ownedHandle);
      child.stdout.on('data',events.stdout);child.stderr.on('data',events.stderr);
      child.on('error',events.error);child.on('exit',code=>{leaderExited=true;events.exit(code);});child.on('close',events.close);
      interrupt=()=>events.error();process.on('SIGINT',interrupt);process.on('SIGTERM',interrupt);
      // If ownership snapshot fails, keep handle but forbid signals; controller
      // reports unverified closure rather than guessing or killing another PID.
      // Capture start identity even if child has not completed setsid/exec yet.
      // Signal-time validation still requires exact group/session AND executable.
      try{const dir='/proc/'+child.pid,s=fs.statSync(dir);identity=parseP6LinuxProcStart(fs.readFileSync(dir+'/stat','utf8'),child.pid,s.uid);
        if(identity.uid!==uid)deny();
      }catch{identity=undefined;events.error();}
      return ownedHandle;
    },
    observeOwned(handle){try{requireOwned(handle);groupEstablished=true;return true;}catch{return false;}},
    groupAbsent(handle){
      if(handle!==ownedHandle||!Number.isSafeInteger(handle.pid)||handle.pid<1)deny();
      // ESRCH for -PID alone is NOT child absence: pre-setsid children may
      // still be alive without a group named PID. Uncaptured identity denies.
      if(!identity)deny();
      if(!groupEstablished){if(leaderExited)deny();requireOwned(handle);groupEstablished=true;}
      if(!leaderExited)return false;
      try{process.kill(-handle.pid,0);return false;}catch(e){if(e?.code==='ESRCH')return canP6ObserveAbsentGroup(!!identity,groupEstablished,leaderExited,true);deny();}
    },
    signalOwned(handle,signal){if(!['SIGTERM','SIGKILL'].includes(signal)||leaderExited)deny();requireOwned(handle);groupEstablished=true;process.kill(-handle.pid,signal);return true;},
    disposePipes(handle){if(handle!==ownedHandle)deny();disposeP6OwnedPipes(child.stdout,child.stderr);},
    pipesClosed(handle){if(handle!==ownedHandle)deny();return child.stdout.closed===true&&child.stderr.closed===true;},
    schedule:(fn,ms)=>setTimeout(fn,ms),cancel:id=>clearTimeout(id),
    finalize(summary){
      if(interrupt){process.removeListener('SIGINT',interrupt);process.removeListener('SIGTERM',interrupt);interrupt=undefined;}
      if(used)preflight();
      if(marker){
        if(!summary||Object.keys(summary).length!==3||typeof summary.processGroupAbsent!=='boolean'||
          [summary.primary,summary.closure].some(v=>v!==null&&(typeof v!=='string'||!/^[A-Z_]{1,64}$/.test(v))))deny();
        writeNew(ROOT+'/supervisor-receipt.json',JSON.stringify({version:1,...summary,
          workerPid:Number.isSafeInteger(child?.pid)?child.pid:null,sourcePins:manifest.files,
          runtimeAdopted:false,workflowAccepted:false})+'\n');
      }
    }
  });
}
function writeNew(path,text){
  const bytes=Buffer.from(text);if(bytes.byteLength>4096)deny();let fd;
  try{fd=fs.openSync(path,'wx',0o600);if(fs.writeSync(fd,bytes,0,bytes.length)!==bytes.length)deny();fs.fsyncSync(fd);}
  finally{if(fd!==undefined)fs.closeSync(fd);}
  let directory;
  try{directory=fs.openSync(ROOT,'r');fs.fsyncSync(directory);}finally{if(directory!==undefined)fs.closeSync(directory);}
}
function snapshot(pin,uid){
  if(fs.realpathSync(pin.path)!==pin.path)deny();
  const a=fs.lstatSync(pin.path,{bigint:true});if(!a.isFile()||a.isSymbolicLink()||a.size!==BigInt(pin.bytes)||(a.mode&0o022n)!==0n||(uid!==undefined&&(a.uid!==BigInt(uid)||(a.mode&0o077n)!==0n)))deny();
  const bytes=fs.readFileSync(pin.path),b=fs.lstatSync(pin.path,{bigint:true});
  if(bytes.byteLength!==pin.bytes||a.ino!==b.ino||a.dev!==b.dev||a.size!==b.size||a.mtimeNs!==b.mtimeNs||fs.realpathSync(pin.path)!==pin.path||crypto.createHash('sha256').update(bytes).digest('hex')!==pin.sha256)deny();
}
