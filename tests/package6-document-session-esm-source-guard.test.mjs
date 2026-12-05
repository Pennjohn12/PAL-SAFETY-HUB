// Loader callback models and retained source TEXT only. Never register hooks,
// import/evaluate SDK code, change native caches, or create a network client.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {prepareDocumentSessionEsmSourceGuard as prepare,DOCUMENT_SESSION_ESM_NODE_SOURCE as pins} from '../tools/package6-document-session-esm-source-guard.mjs';
const retained=JSON.parse(fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json','utf8'));
const root=retained.root,folder='.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/';
const url=relative=>pathToFileURL(path.win32.join(root,relative)).href;
const entry=url(folder+'index.js'),parent=url('.pnpm/gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js');
const denied={message:'P6_DOCUMENT_SESSION_ESM_SOURCE_DENIED'};
const hash=b=>createHash('sha256').update(b).digest('hex');
function fixture(){
  const moduleApi={_cache:Object.create(null),prototype:{}},records=new Map(),calls=[];
  const loader={
    load(filename,parent,isMain){
      assert.equal(this,moduleApi);assert.equal(parent,null);assert.equal(isMain,false);calls.push(filename);
      const exports=Object.freeze({synthetic:true}),record=Object.assign(Object.create(moduleApi.prototype),{filename,loaded:true,exports});
      records.set(filename,record);moduleApi._cache[filename]=record;return exports;
    },
    assertCurrent(){for(const [name,record] of records)if(moduleApi._cache[name]!==record)throw Error('fake-original-loader-rejected-drift');return true;}
  };
  const guard=prepare({retained,loader,moduleApi});
  const resolve=(specifier,from,target,format='module',change)=>{
    const ctx={parentURL:from,conditions:['node','import','module-sync','node-addons'],importAttributes:{}};
    const result={url:target,format};let delegates=0;
    const returned=guard.hooks.resolve(specifier,ctx,(s,c)=>{delegates++;assert.equal(s,specifier);assert.equal(c,ctx);change?.(result,ctx);return result;});
    assert.equal(returned,result);assert.equal(delegates,1);return returned;
  };
  const load=(target,format='module',change)=>{
    const source=target.startsWith('node:')?null:fs.readFileSync(fileURLToPath(target));
    const result={format,source};const ctx={format,conditions:['node','import'],importAttributes:{}};let delegates=0;
    const returned=guard.hooks.load(target,ctx,(u,c)=>{delegates++;assert.equal(u,target);assert.equal(c,ctx);change?.(result,ctx);return result;});
    assert.equal(returned,result);assert.equal(returned.source,result.source);assert.equal(delegates,1);return returned;
  };
  const start=()=>{guard.preloadCjs();resolve('node-fetch',parent,entry);load(entry);};
  const core=()=>{for(const name of ['response.js','body.js']){resolve('./'+name,entry,url(folder+name));load(url(folder+name));}};
  return {guard,loader,moduleApi,records,calls,resolve,load,start,core};
}

test('pinned Node source supports synchronous hooks and reuse of already observed CJS allocations',()=>{
  const sources=process.binding('natives'); // Node binary text, never SDK evaluation.
  for(const [key,pin] of Object.entries({
    'internal/modules/customization_hooks':pins.customizationHooks,'internal/modules/cjs/loader':pins.cjsLoader,
    'internal/modules/esm/loader':pins.esmLoader,'internal/modules/esm/translators':pins.esmTranslators
  }))assert.equal(hash(sources[key]),pin);
  assert.ok(sources['internal/modules/customization_hooks'].includes('return new ModuleHooks(resolve, load);'));
  assert.match(sources['internal/modules/esm/translators'],/if \(!module\.loaded\) \{\r?\n      loadCJS\(module, source, url, filename, !!isMain\);/);
  assert.ok(sources['internal/modules/cjs/loader'].includes('const { source, format: loadedFormat } = loadSource(module, filename, format);'));
  assert.ok(sources['internal/modules/esm/loader'].includes('let job = this.loadCache.get(url, resolvedImportAttributes.type);'));
});

test('existing loader preloads two CJS shims; exact source records pass unchanged without export/native credit',()=>{
  const f=fixture();f.start();f.core();assert.equal(f.guard.assertSourceBoundary(),true);
  assert.equal(f.calls.length,2);assert.ok(f.calls[0].endsWith('streams.cjs'));assert.ok(f.calls[1].endsWith('node-domexception\\index.js'));
  f.resolve('node:http',entry,'node:http','builtin');f.load('node:http','builtin');
  f.guard.close();const d=f.guard.diagnostic();assert.equal(d.closed,true);assert.equal(d.loadedFiles,3);assert.equal(d.preloadedCjs,2);
  for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady','exportProvenance','allocationProvenance','hookInstalled'])assert.equal(d[key],false);
});

test('exact already-observed CommonJS modules may use null source but never new allocation or reinterpretation',()=>{
  const f=fixture();f.start();const shim=url('.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/streams.cjs');
  const blob=url('.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/index.js');f.resolve('fetch-blob',entry,blob);f.load(blob);
  f.resolve('./streams.cjs',blob,shim,'commonjs');const record=f.moduleApi._cache[fileURLToPath(shim)];
  const result=f.load(shim,'commonjs',r=>r.source=null);assert.equal(result.source,null);
  assert.equal(f.moduleApi._cache[fileURLToPath(shim)],record);f.core();f.guard.close();
  const g=fixture();g.start();g.resolve('fetch-blob',entry,blob);g.load(blob);g.resolve('./streams.cjs',blob,shim,'module');assert.throws(()=>g.load(shim,'module'),denied);
});

test('missing preload, replaced observed CJS allocation and changed original loader fail closed',()=>{
  const no=fixture();let delegated=0;
  assert.throws(()=>no.guard.hooks.resolve('node-fetch',{parentURL:parent,conditions:[],importAttributes:{}},()=>{delegated++;return {url:entry};}),denied);assert.equal(delegated,0);
  const replaced=fixture();replaced.start();replaced.moduleApi._cache[replaced.calls[0]]={...replaced.moduleApi._cache[replaced.calls[0]]};
  assert.throws(()=>replaced.guard.assertSourceBoundary(),denied);
  const changed=fixture();changed.start();changed.loader.load=()=>{};assert.throws(()=>changed.core(),denied);
});

test('wrong entry, unknown parent, URL aliases and unrelated retained files are rejected',()=>{
  for(const kind of ['wrong-parent','query','other-file','foreign-url']){
    const f=fixture();f.guard.preloadCjs();
    const target=kind==='query'?entry+'?alias=1':kind==='other-file'?url('.pnpm/gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js'):kind==='foreign-url'?'https://example.invalid/entry.js':entry;
    assert.throws(()=>f.resolve('node-fetch',kind==='wrong-parent'?entry:parent,target),denied);
  }
  const f=fixture();f.start();assert.throws(()=>f.resolve('./body.js',url(folder+'response.js'),url(folder+'body.js')),denied);
});

test('modified loader-returned bytes, format, context or short-circuit cannot pass',()=>{
  for(const kind of ['bytes','format','context','short-circuit']){
    const f=fixture();f.guard.preloadCjs();f.resolve('node-fetch',parent,entry);
    assert.throws(()=>f.load(entry,'module',(r,c)=>{if(kind==='bytes')r.source=Buffer.from('changed');if(kind==='format')r.format='commonjs';if(kind==='context')c.format='commonjs';if(kind==='short-circuit')r.shortCircuit=true;}),denied);
    assert.equal(f.guard.diagnostic().unsafe,true);assert.throws(()=>f.guard.assertSourceBoundary(),denied);
  }
});

test('worker/polyfill fallback, builtin substitution and previously unobserved import attributes are denied',()=>{
  for(const spec of ['node:worker_threads','node:process','node:stream/web']){
    const f=fixture();f.start();assert.throws(()=>f.resolve(spec,entry,spec,'builtin'),denied);
  }
  const f=fixture();f.start();f.resolve('node:buffer',entry,'node:buffer','builtin');
  assert.throws(()=>f.load('node:buffer','builtin',r=>r.source='substitute'),denied);
  const g=fixture();g.guard.preloadCjs();
  assert.throws(()=>g.guard.hooks.resolve('node-fetch',{parentURL:parent,conditions:[],importAttributes:{type:'json'}},()=>({url:entry,format:'module'})),denied);
});

test('accessors, reentry, second preload/import and incomplete close cannot manufacture acceptance',()=>{
  let calls=0;const input={retained,get loader(){calls++;return {};},moduleApi:{}};
  assert.throws(()=>prepare(input),denied);assert.equal(calls,0);
  const f=fixture();f.guard.preloadCjs();
  assert.throws(()=>f.resolve('node-fetch',parent,entry,'module',()=>{assert.throws(()=>f.guard.preloadCjs(),denied);}),denied);
  const g=fixture();g.start();assert.throws(()=>g.guard.preloadCjs(),denied);
  const h=fixture();h.start();assert.throws(()=>h.resolve('node-fetch',parent,entry),denied);
  const incomplete=fixture();incomplete.start();assert.throws(()=>incomplete.guard.close(),denied);assert.equal(incomplete.guard.diagnostic().closed,true);
});

test('an allowed file or builtin cannot be substituted for the exact requested import edge',()=>{
  const f=fixture();f.start();assert.throws(()=>f.resolve('./body.js',entry,url(folder+'request.js')),denied);
  const g=fixture();g.start();assert.throws(()=>g.resolve('node:http',entry,'node:fs','builtin'),denied);
  const h=fixture();h.start();assert.throws(()=>h.resolve('fetch-blob',entry,url(folder+'body.js')),denied);
});

test('a cached dependency with a resolve but no observed load cannot inherit source credit',()=>{
  const f=fixture();f.start();f.core();f.resolve('fetch-blob',entry,url('.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/index.js'));
  assert.throws(()=>f.guard.assertSourceBoundary(),denied);assert.equal(f.guard.diagnostic().primary,'UNOBSERVED_ESM_CACHE_ENTRY');
});
