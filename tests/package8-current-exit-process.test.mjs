// Focused local lifecycle test. No SDK, emulator, network, ACL change or data.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {SUCCESS_MARKER} from '../tools/package8-current-exit-r01-helper.mjs';

test('real Node exits after flushing the shared helper despite a referenced interval',()=>{
  const helper=new URL('../tools/package8-current-exit-r01-helper.mjs',import.meta.url);
  assert.equal(createHash('sha256').update(readFileSync(helper)).digest('hex'),
    'bc42122df8f0bb65a4bef29ed0cea23fcaeb7eb354a4721b49ca69de52a5822d');
  const source=`
    import net from 'node:net';
    import tls from 'node:tls';
    import dns from 'node:dns';
    import dgram from 'node:dgram';
    import cp from 'node:child_process';
    import workers from 'node:worker_threads';
    import {syncBuiltinESMExports} from 'node:module';
    import {flushSuccessfulCompletion} from ${JSON.stringify(helper.href)};
    const denied=()=>{throw Error('EXIT_TEST_FORBIDDEN');};
    net.Socket.prototype.connect=denied;net.Server.prototype.listen=denied;
    tls.connect=denied;tls.createServer=denied;dgram.createSocket=denied;
    for(const api of [dns,dns.promises])for(const key of Object.keys(api))if(typeof api[key]==='function')api[key]=denied;
    for(const key of ['spawn','exec','execFile','spawnSync','execSync','execFileSync','fork'])cp[key]=denied;
    workers.Worker=class{constructor(){denied();}};globalThis.fetch=denied;syncBuiltinESMExports();
    const retained=setInterval(()=>{},1000);if(!retained.hasRef())throw Error('MISSING_REF');
    flushSuccessfulCompletion({write:process.stdout.write.bind(process.stdout),exit:process.exit.bind(process),schedule:setTimeout,cancel:clearTimeout});
  `;
  const result=spawnSync(process.execPath,['--input-type=module','--eval',source],{
    timeout:5000,encoding:'utf8',maxBuffer:65536,windowsHide:true,
    env:{SystemRoot:process.env.SystemRoot||'C:\\Windows',NODE_OPTIONS:''}
  });
  assert.equal(result.error,undefined);assert.equal(result.signal,null);
  assert.equal(result.status,0);assert.equal(result.stderr,'');assert.equal(result.stdout,SUCCESS_MARKER);
});
