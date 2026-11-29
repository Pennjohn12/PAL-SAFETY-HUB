// Injected DNS surface only: no SDK, native resolver, network or runtime launch.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {installCurrentRecoveryDnsGuard} from '../tools/package8-current-recovery-r02-dns.mjs';
import {loopbackOptions} from '../tools/package8-current-recovery-r02-scope.mjs';
function fixture(){let calls=0;const native=()=>{calls++;throw Error('NATIVE_DNS_CALLED');};
  const dns={Resolver:native,lookup:native,resolve:native,resolveFuture:native,promises:{Resolver:native,lookup:native,resolve:native,resolveFuture:native}};
  const result=installCurrentRecoveryDnsGuard(dns);return {dns,result,calls:()=>calls};}
test('grpc-style promise resolver construction is valid but creates no native DNS capability',()=>{
  const f=fixture(),resolver=new f.dns.promises.Resolver();
  assert.deepEqual(resolver.getServers(),[]);resolver.cancel();assert.equal(f.calls(),0);
  assert.equal(f.result.nativeResolverConstructed,false);assert.equal(f.result.externalDnsAllowed,false);
  assert.throws(()=>resolver.setServers(['8.8.8.8']),/DNS_DENIED/);
  assert.throws(()=>resolver.setLocalAddress('127.0.0.1'),/DNS_DENIED/);
  assert.throws(()=>new f.dns.promises.Resolver({timeout:1}),/DNS_DENIED/);
});
test('all callback and promise resolver queries deny external and local DNS resolution',async()=>{
  const {dns,calls}=fixture(),resolver=new dns.Resolver(),promises=new dns.promises.Resolver();
  for(const method of ['resolve','resolve4','resolve6','resolveAny','resolveCaa','resolveCname','resolveMx','resolveNaptr','resolveNs','resolvePtr','resolveSoa','resolveSrv','resolveTxt','reverse','resolveFuture']){
    assert.throws(()=>resolver[method]('example.com',()=>{}),/DNS_DENIED/);
    await assert.rejects(promises[method]('example.com'),/DNS_DENIED/);
    assert.throws(()=>dns[method]('localhost',()=>{}),/DNS_DENIED/);
    await assert.rejects(dns.promises[method]('localhost'),/DNS_DENIED/);
  }
  assert.throws(()=>dns.lookup('example.com',()=>{}),/DNS_DENIED/);
  await assert.rejects(dns.promises.lookup('example.com'),/DNS_DENIED/);assert.equal(calls(),0);
});
test('literal local lookup remains synthetic and transport remains exact-port restricted',async()=>{
  const {dns,calls}=fixture();
  await new Promise((resolve,reject)=>dns.lookup('localhost',{all:true},(error,rows)=>{try{
    assert.equal(error,null);assert.deepEqual(rows,[{address:'127.0.0.1',family:4}]);resolve();}catch(e){reject(e);}}));
  assert.deepEqual(await dns.promises.lookup('127.0.0.1'),{address:'127.0.0.1',family:4});
  assert.deepEqual(loopbackOptions([{host:'127.0.0.1',port:8095}]),[{host:'127.0.0.1',port:8095},undefined]);
  assert.throws(()=>loopbackOptions([{host:'127.0.0.1',port:53}]),/SCOPE_DENIED/);assert.equal(calls(),0);
});
test('R02 host installs closed constructor guard before SDK without weakening network limits',()=>{
  const text=fs.readFileSync(new URL('../tools/package8-current-recovery-r02-host.mjs',import.meta.url),'utf8');
  assert.ok(text.indexOf('installCurrentRecoveryDnsGuard(dns);')<text.indexOf('const sdk=createRequire'));
  for(const marker of ['TLS_DENIED','UDP_DENIED','PROCESS_DENIED','WORKER_DENIED','FETCH_DENIED','JR_ONE_RUN','final-owned-records.json','ephemeralDatabaseEndsOnShutdown:true'])assert.ok(text.includes(marker));
  assert.equal(text.includes("Object.keys(dns.promises)"),false);
});
