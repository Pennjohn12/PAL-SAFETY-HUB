// Exact one-use exit-only witness. No SDK/backend/data operations.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import cp from 'node:child_process';
import workers from 'node:worker_threads';
import {syncBuiltinESMExports} from 'node:module';
import {createHash} from 'node:crypto';
import {flushSuccessfulCompletion} from './package8-current-exit-r01-helper.mjs';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-current-exit-r01',norm=s=>s.replaceAll('\\','/');
const fail=()=>{throw Error('P8_EXIT_WITNESS_DENIED');};
const hash=b=>createHash('sha256').update(b).digest('hex');
const argv=process.argv.slice(2);
if(argv.length!==2||process.env.PAL_APPROVED_P8_EXIT!=='JR_ONE_RUN'||norm(process.cwd())!==root)fail();
const raw=fs.readFileSync(argv[0]);if(hash(raw)!==argv[1])fail();const plan=JSON.parse(raw);
if(plan.root!==root||plan.executor!=='JR'||plan.hostMs!==10000||plan.supervisorMs!==30000||norm(process.execPath)!==plan.node)fail();
for(const pin of plan.files){const s=fs.lstatSync(pin.path),b=fs.readFileSync(pin.path);
  if(!s.isFile()||s.isSymbolicLink()||norm(fs.realpathSync(pin.path))!==pin.path||b.length!==pin.bytes||hash(b)!==pin.sha256)fail();}
// Deny all networking/process creation before the supervisor releases this host.
net.Socket.prototype.connect=fail;net.Server.prototype.listen=fail;tls.connect=fail;tls.createServer=fail;dgram.createSocket=fail;
for(const api of [dns,dns.promises])for(const key of Object.keys(api))if(typeof api[key]==='function')api[key]=fail;
for(const key of ['spawn','exec','execFile','spawnSync','execSync','execFileSync','fork'])cp[key]=fail;
workers.Worker=class{constructor(){fail();}};globalThis.fetch=fail;syncBuiltinESMExports();
const hard=setTimeout(()=>process.exit(1),10000);
let input='';process.stdin.setEncoding('utf8');
const receive=b=>{input+=b;if(Buffer.byteLength(input)>100)fail();if(!input.includes('\n'))return;
  process.stdin.off('data',receive);process.stdin.pause();if(input!==`GO ${argv[1]}\n`)fail();
  // Intentionally leave this referenced interval alive. Successful exit must
  // come from the exact helper, not from an empty event loop.
  const retained=setInterval(()=>{},1000);if(!retained.hasRef())fail();
  fs.writeFileSync(root+'/witness-evidence.json',JSON.stringify({kind:'EXIT_HELPER_ONLY_NOT_R03_NATIVE_HOST',
    referencedInterval:true,records:0,sdkImports:0,backendProcesses:0,networkCalls:0,
    helperSha256:plan.helperSha256,hostCandidateSha256:plan.hostCandidateSha256,planSha256:argv[1]})+'\n',{flag:'wx'});
  clearTimeout(hard);
  flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout});
};
process.stdin.on('data',receive);process.stdin.resume();
