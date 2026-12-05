// Pure local source preparation. Explicitly forbids network/process use before
// importing the repository generator. This is not a native-test entry point.
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import cp from 'node:child_process';
import workers from 'node:worker_threads';
import {syncBuiltinESMExports} from 'node:module';
const deny=()=>{throw Error('P6_R11_PREPARATION_EXTERNAL_OPERATION_DENIED');};
net.Socket.prototype.connect=deny;net.Server.prototype.listen=deny;
tls.connect=deny;dgram.createSocket=deny;workers.Worker=deny;
for(const object of [dns,dns.promises])for(const key of Object.keys(object))if(typeof object[key]==='function')object[key]=deny;
for(const key of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'])cp[key]=deny;
globalThis.fetch=deny;syncBuiltinESMExports();
const {buildPairedExecutionPlanR11}=await import('./package6-client-server-rules-execution-plan-r11.mjs');
const plan=buildPairedExecutionPlanR11();
const bytes=JSON.stringify(plan,null,2)+'\n';
fs.writeFileSync(new URL('./package6-client-server-rules-execution-plan-r11.json',import.meta.url),bytes,{flag:'wx'});
console.log(JSON.stringify({sourceOnly:true,pins:plan.files.length,phase:plan.executionPhase,bytes:Buffer.byteLength(bytes),runtimeRootCreated:false}));
