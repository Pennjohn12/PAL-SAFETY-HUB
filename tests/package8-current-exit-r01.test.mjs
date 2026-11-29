import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {flushSuccessfulCompletion,SUCCESS_MARKER} from '../tools/package8-current-exit-r01-helper.mjs';
function ports(){const events=[];let callback,timeout;return {events,get callback(){return callback;},get timeout(){return timeout;},
  p:{write:(text,cb)=>{events.push(['write',text]);callback=cb;},exit:code=>events.push(['exit',code]),schedule:(fn,ms)=>{timeout=fn;events.push(['timer',ms]);return 7;},cancel:id=>events.push(['cancel',id])}};}
test('completion waits for flushed stdout then exits despite unrelated referenced work',()=>{
  const f=ports();flushSuccessfulCompletion(f.p);assert.equal(f.events.some(e=>e[0]==='exit'),false);
  f.callback();assert.deepEqual(f.events.at(-1),['exit',0]);assert.deepEqual(f.events.at(-2),['cancel',7]);
  f.callback();f.timeout();assert.equal(f.events.filter(e=>e[0]==='exit').length,1);
});
test('write errors, thrown writes and flush timeout cannot produce successful exit',()=>{
  for(const mode of ['callback','throw','timeout']){const f=ports();if(mode==='throw')f.p.write=()=>{throw Error('write');};
    flushSuccessfulCompletion(f.p);if(mode==='callback')f.callback(Error('write'));if(mode==='timeout')f.timeout();
    assert.deepEqual(f.events.at(-1),['exit',1]);}
});
test('R03 source binds exact helper after native closures/evidence rather than weak exitCode',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-current-recovery-r03-host.mjs',import.meta.url),'utf8');
  assert.ok(source.includes("from './package8-current-exit-r01-helper.mjs'"));
  assert.ok(source.indexOf('await deadline(db.terminate()')<source.indexOf("phase('CLOSED')"));
  assert.ok(source.indexOf("'BACKEND_STOP_TIMEOUT'")<source.indexOf("phase('CLOSED')"));
  assert.ok(source.indexOf("write('host-result.json'")<source.indexOf('main().then(()=>flushSuccessfulCompletion('));
  assert.equal(source.includes('process.exitCode=0'),false);assert.equal(SUCCESS_MARKER.endsWith('\n'),true);
});
test('minimal witness keeps a referenced timer and forbids native service/network work',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-current-exit-r01-witness.mjs',import.meta.url),'utf8');
  assert.ok(source.includes('const retained=setInterval(()=>{},1000);if(!retained.hasRef())fail();'));
  assert.ok(source.includes("from './package8-current-exit-r01-helper.mjs'"));
  assert.ok(source.includes("kind:'EXIT_HELPER_ONLY_NOT_R03_NATIVE_HOST'"));
  for(const marker of ['net.Socket.prototype.connect=fail','tls.connect=fail','dgram.createSocket=fail','globalThis.fetch=fail','workers.Worker=class','process.exit(1),10000'])assert.ok(source.includes(marker),marker);
  assert.equal(/(?:firebase-admin|initializeApp|getFirestore|\.spawn\()/.test(source),false);
});
