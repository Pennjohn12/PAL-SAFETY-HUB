import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {SourceTextModule} from 'node:vm';
const source=fs.readFileSync(new URL('../tools/package8-loopback-runtime-source.mjs',import.meta.url),'utf8');
test('runtime source parses UNLINKED with closed built-in and reviewed local dependencies only',()=>{
  const m=new SourceTextModule(source);assert.equal(m.status,'unlinked');
  assert.deepEqual([...m.dependencySpecifiers],['node:fs','node:path','node:http','node:crypto','./package8-loopback-dom-source.mjs',
    './package8-loopback-node-adapter-source.mjs','./package8-loopback-listener-contract.mjs']);
  assert.ok(!/\.request\(|\.get\(|fetch\(|https:|exec\(|spawn\(|unlink|rmSync|mkdir/.test(source));
});
test('future runtime requires exact flag executor tool marker and source pins; fixed outputs not arbitrary serving',()=>{
  for(const part of ['--approved-loopback-dom-runtime','CONTROL_ROOM','process.execPath!==NODE',"fs.openSync(path.join(ROOT,name),'wx')",
    "fs.fsyncSync(file)",'ATTEMPT_STARTED','ONE_LOOPBACK_ATTEMPT_NO_RETRY','artifact.manifest.htmlSha256!==FIXTURE',
    'NOT_INDEPENDENT_OS_SHUTDOWN_OR_BROWSER_ACCEPTANCE','http.createServer(options,handler)'])assert.ok(source.includes(part));
  assert.equal(Buffer.byteLength('ONE_LOOPBACK_ATTEMPT_NO_RETRY\n'),Number(/item.size!==(\d+)/.exec(source)[1]));
  assert.ok(source.indexOf('if(!authorized)')<source.indexOf("fixedWrite('server-receipt.json'"));
});
