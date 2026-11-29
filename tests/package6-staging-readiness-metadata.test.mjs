import test from 'node:test';
import assert from 'node:assert/strict';
import {collectP6ReadinessMetadata,P6_METADATA_TARGETS} from '../tools/package6-staging-readiness-metadata.mjs';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const signal=()=>new AbortController().signal;
function body(value){const raw=Buffer.from(typeof value==='string'?value:JSON.stringify(value));let sent=false;return {getReader:()=>({read:async()=>sent?{done:true}:(sent=true,{done:false,value:raw}),cancel:async()=>{},releaseLock(){}})};}
test('offline metadata projection makes exactly four fixed control-plane GETs and never returns extra provider data',async()=>{
  const calls=[];const result=await collectP6ReadinessMetadata({token:'synthetic-token',signal:signal(),request:async(url,options)=>{
    calls.push({url,options});const name=decodeURIComponent(new URL(url).pathname.slice('/v2/'.length));
    return {status:200,body:body({name,state:'ACTIVE',environment:'GEN_2',buildConfig:{runtime:'nodejs22',entryPoint:name.split('/').at(-1),source:{PRIVATE:'not output'}},serviceConfig:{serviceAccountEmail:'synthetic@example.invalid'},PRIVATE:'not output'})};
  }});
  assert.equal(calls.length,4);assert.deepEqual(result.records.map(r=>r.target),P6_METADATA_TARGETS);
  for(const c of calls){const url=new URL(c.url);assert.equal(url.hostname,'cloudfunctions.googleapis.com');assert.ok(url.pathname.startsWith('/v2/projects/pal-safety-hub-staging/locations/us-central1/functions/'));assert.equal(c.options.method,'GET');assert.equal(c.options.redirect,'error');assert.ok(url.searchParams.get('fields').includes('serviceAccountEmail'));}
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE|synthetic-token/);
});
test('404 records absence without retry; denied metadata stops after that single attempt and omits provider body',async()=>{
  let calls=0;const absent=await collectP6ReadinessMetadata({token:'synthetic',signal:signal(),request:async()=>{calls++;return {status:404};}});assert.equal(calls,4);assert.ok(absent.records.every(r=>r.state==='ABSENT'));
  calls=0;await assert.rejects(collectP6ReadinessMetadata({token:'synthetic',signal:signal(),request:async()=>{calls++;return {status:403,body:{getReader:()=>{throw Error('PRIVATE');}}};}}),e=>e.safeCode==='HTTP_403'&&!e.message.includes('PRIVATE'));assert.equal(calls,1);
});
test('oversize body changed resource malformed metadata and already-aborted scope fail closed without retries',async()=>{
  for(const reply of [body(' '.repeat(65537)),body({name:'projects/other',state:'ACTIVE'}),body('{'),body({name:'projects/pal-safety-hub-staging/locations/us-central1/functions/getSensitivePayrollReviewV1',state:42})]){
    let calls=0;await assert.rejects(collectP6ReadinessMetadata({token:'synthetic',signal:signal(),request:async()=>{calls++;return {status:200,body:reply};}}));assert.equal(calls,1);
  }
  const controller=new AbortController();controller.abort();let calls=0;await assert.rejects(collectP6ReadinessMetadata({token:'synthetic',signal:controller.signal,request:()=>calls++}),e=>e.safeCode==='DEADLINE');assert.equal(calls,0);
});

test('attempt evidence failure prevents a request and private-root failures cannot write into an old evidence root',async()=>{
  let calls=0;await assert.rejects(collectP6ReadinessMetadata({token:'synthetic',signal:signal(),onAttempt:()=>{throw Error('synthetic evidence refusal');},request:()=>calls++}));assert.equal(calls,0);
  const source=fs.readFileSync(new URL('../tools/package6-staging-readiness-metadata.mjs',import.meta.url),'utf8');
  assert.ok(source.indexOf('checkPin();')<source.indexOf("command(['auth','list'"));
  assert.match(source,/if\(ownedRoot\)try\{writeNew/);assert.match(source,/if\(fs.existsSync\(root\)\)fail\('ROOT_EXISTS'\)/);
  assert.match(source,/mode:0o700/);assert.match(source,/fs.openSync\(file,'wx',0o600\)/);
  const environmentGuard=source.indexOf("fail('ENV_OVERRIDE')"),createRoot=source.indexOf('fs.mkdirSync(root');
  assert.ok(environmentGuard>=0&&environmentGuard<createRoot);
  for(const name of ['NODE_OPTIONS','NODE_EXTRA_CA_CERTS','NODE_USE_ENV_PROXY','HTTPS_PROXY'])assert.ok(source.includes("'"+name+"'"));
});

test('token command fixes the existing account and property-free configuration with no login or secret argument',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-staging-readiness-metadata.mjs',import.meta.url),'utf8');
  assert.match(source,/token=command\(\['auth','print-access-token','--account='\+ACCOUNT,'--configuration=NONE'\]\)/);
  assert.doesNotMatch(source,/command\(\['auth','(?:login|activate-service-account|application-default)'/);
  for(const flag of ["CLOUDSDK_CORE_DISABLE_FILE_LOGGING:'true'","CLOUDSDK_CORE_LOG_HTTP:'false'","CLOUDSDK_CORE_VERBOSITY:'none'","CLOUDSDK_CORE_MAX_LOG_DAYS:'0'"])assert.ok(source.includes(flag));
  assert.doesNotMatch(source,/env:\{\.\.\.process\.env|writeNew\([^\n;]*\btoken\b|console\.log\([^\n;]*\btoken\b/);
  assert.ok(source.indexOf("fail('ACCOUNT')")<source.indexOf('token=command('));
  assert.ok(source.indexOf("fail('PROJECT')")<source.indexOf('token=command('));
});

test('current Cloud Shell26 diagnostic does not satisfy the unchanged pinned reader22 host contract',()=>{
  const bytes=fs.readFileSync(new URL('../tools/package6-staging-readiness-metadata.mjs',import.meta.url));
  assert.equal(bytes.length,7797);assert.equal(createHash('sha256').update(bytes).digest('hex'),'ec679798461e6d34f6fc188b257aa2dd7ff5b58f47a59d2cb0822ea1da252e45');
  const source=bytes.toString('utf8'),matches=[...source.matchAll(/!process\.versions\.node\.startsWith\('([^']+)'\)/g)];
  assert.equal(matches.length,1);assert.equal(matches[0][1],'22.');
  assert.equal('26.13.0'.startsWith(matches[0][1]),false);assert.equal('22.23.2'.startsWith(matches[0][1]),true);
  assert.ok(source.indexOf("fail('APPROVAL_OR_HOST')")<source.indexOf('fs.mkdirSync(root'));
});

test('source-only compatibility inventory finds builtins but establishes no Node26 execution acceptance',()=>{
  const source=fs.readFileSync(new URL('../tools/package6-staging-readiness-metadata.mjs',import.meta.url),'utf8');
  assert.deepEqual([...source.matchAll(/^import .* from '([^']+)';/gm)].map(row=>row[1]),['node:fs','node:os','node:path','node:url','node:child_process','node:crypto']);
  for(const seam of ['response.body.getReader()','AbortSignal.timeout(15000)','request:fetch','spawnSync(\'gcloud\'','fs.fsyncSync(fd)','process.getuid()'])assert.ok(source.includes(seam));
  // This test runs on the retained local22 only. Import inventory and version
  // predicate do not qualify26 streams/fetch/TLS/process/evidence behavior.
  assert.ok(source.includes("!process.versions.node.startsWith('22.')"));
});
