import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {prepareTargetedUploadBuildSupervisor} from '../tools/package6-targeted-upload-build-supervisor-source.mjs';

test('one fixed source and immutable build references feed the direct supervisor without changing the archive',()=>{
  const bundle=prepareTargetedUploadBuildSupervisor();
  assert.equal(bundle.executionApproved,false);assert.equal(bundle.deploymentReady,false);
  assert.equal(bundle.state,'HISTORICAL_R05_CONSUMED_NOT_EXECUTABLE');
  assert.equal(bundle.historicalApprovalConsumed,true);assert.equal(bundle.executionReady,false);
  assert.equal(bundle.qualificationInvocation,null);assert.equal(bundle.buildInvocation,null);
  assert.deepEqual(bundle.transferCommands,[]);
  assert.equal(bundle.plan.source.sha256,'37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9');
  assert.equal(bundle.plan.source.bytes,54751);
  assert.equal(bundle.plan.source.object,`pal-p6-targeted-upload-build-r01/source/align-r05-${bundle.plan.source.sha256}.tar.gz`);
  const byName=Object.fromEntries(bundle.files.map(f=>[f.name,f]));
  assert.deepEqual(Object.keys(byName),['source.tar.gz','build.json','candidate-build.sh','offline-check.sh']);
  for(const f of bundle.files)assert.equal(createHash('sha256').update(f.bytes).digest('hex'),f.sha256);
  assert.ok(gunzipSync(byName['source.tar.gz'].bytes).length>54751);
  assert.equal(createHash('md5').update(byName['source.tar.gz'].bytes).digest('base64'),bundle.plan.source.md5Hash);
  // Independent CRC32C table computation checks the upload receipt value.
  const table=Array.from({length:256},(_,i)=>{for(let j=0;j<8;j++)i=(i&1)?(i>>>1)^0x82f63b78:i>>>1;return i>>>0;});
  let crc=0xffffffff;for(const byte of byName['source.tar.gz'].bytes)crc=(crc>>>8)^table[(crc^byte)&255];
  const result=Buffer.alloc(4);result.writeUInt32BE((crc^0xffffffff)>>>0);
  assert.equal(bundle.plan.source.crc32c,result.toString('base64'));
  const script=byName['candidate-build.sh'].bytes.toString();
  assert.equal(script.includes('__PAL_BUILD_PLAN_BASE64__'),false);
  const encoded=script.match(/^PAL_PLAN_B64='([^']+)'$/m)[1];
  assert.deepEqual(JSON.parse(Buffer.from(encoded,'base64')),bundle.plan);
  assert.equal(byName['build.json'].sha256,bundle.plan.configSha256);
  // R06 must not rewrite the already approved/executed R05 artifact bytes.
  const historicalPins={
    'source.tar.gz':'37976d7478c829adbe8c2bcef3edf8003d02ede5a3c5c77f6f77583c862d35b9',
    'build.json':'52c7e4b3a0e9c6b2639832b30f6d416d49984f769a6b0d37cb37313939b7a49c',
    'candidate-build.sh':'870179849e05d387b6ff4e65877a0b1b5880977f412396f87c4878d7eccb5ee9',
    'offline-check.sh':'fbbb4041034b2c221cb0da5ad4176b7e29476a78a449e838dfb6a30cd731bd2e'
  };
  for(const [name,digest] of Object.entries(historicalPins))assert.equal(byName[name].sha256,digest);
  const config=JSON.parse(byName['build.json'].bytes);
  assert.deepEqual(config.tags,['pal-align-r05','source-37976d7478c829ad']);
  const args=config.steps[0].args;
  for(const key of ['--builder','--run-image','--lifecycle-image'])assert.match(args[args.indexOf(key)+1],/@sha256:[a-f0-9]{64}$/);
  assert.equal(args.includes('--trust-builder'),false);
  assert.equal(config.timeout,'900s');assert.equal(config.queueTtl,'300s');
  assert.deepEqual(config.options.sourceProvenanceHash,['SHA256']);
});

test('prepared transfer round-trips all four files and admits no interpolated source or overwrite',()=>{
  const bundle=prepareTargetedUploadBuildSupervisor();
  const chunks=new Map();
  for(const wrapped of bundle.historicalTransferCommands){
    assert.ok(wrapped.startsWith('(set +x; umask 077; set -o noclobber; ')&&wrapped.endsWith(')'));
    const line=wrapped.slice('(set +x; umask 077; set -o noclobber; '.length,-1);
    const match=line.match(/^printf '%s' '([A-Za-z0-9+/=]+)' >> '([^']+)\.b64'$/);
    if(match){assert.ok(match[1].length<=6000);const name=match[2].split('/').at(-1);chunks.set(name,(chunks.get(name)??'')+match[1]);}
  }
  for(const file of bundle.files)assert.deepEqual(Buffer.from(chunks.get(file.name),'base64'),file.bytes);
  assert.match(bundle.historicalTransferCommands[0],/test ! -e .*test ! -L .*mkdir -m 700/);
  assert.match(bundle.historicalTransferCommands[0],/noclobber/);
  assert.equal(bundle.historicalTransferCommands.filter(c=>c.includes('; base64 -d ')).length,4);
  assert.match(bundle.historicalQualificationInvocation,/--offline-only\)$/);
  assert.match(bundle.historicalBuildInvocation,/--approve-align-r05\)$/);
});

test('generated transport admits create-only upload and owned cancellation without deploying or retrying',()=>{
  const {files,plan}=prepareTargetedUploadBuildSupervisor();
  const script=files.find(f=>f.name==='candidate-build.sh').bytes.toString();
  // Source review checks only; native Bash/jq behavior is explicitly still unrun.
  assert.match(script,/ifGenerationMatch=0/);
  assert.match(script,/--retry 0 --proto '=https'/);
  assert.match(script,/--config -/);assert.doesNotMatch(script,/--location|curl -L|gcloud builds submit|gcloud run deploy|firebase deploy/);
  assert.match(script,/pal_build_ok \|\| return 1\n  OWNED_ID=/);
  assert.match(script,/\[\[ -n "\$OWNED_ID" && "\$TERMINAL" != true \]\]/);
  assert.match(script,/PRIMARY='BUILD_CREATE_OUTCOME_UNCONFIRMED'/);
  assert.match(script,/CLOSURE='CANCELLATION_OUTCOME_UNCONFIRMED'/);
  assert.equal(plan.networkRequests,2+1+1+1+50+1+6);
  assert.ok((plan.normalPolls-1)*plan.pollSeconds>=1200);
  assert.ok(plan.networkRequests*plan.responseBytes<plan.evidenceBytes);
  const harness=files.find(f=>f.name==='offline-check.sh').bytes.toString();
  assert.match(harness,/pal_http\(\)/);assert.match(harness,/lost-create wrong-create-owner read-failure closure-failure bad-provenance/);
  assert.match(harness,/sha256sum source.tar.gz build.json candidate-build.sh offline-check.sh/);
});
