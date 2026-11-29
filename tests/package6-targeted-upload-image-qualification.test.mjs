import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import path from 'node:path';
import crypto from 'node:crypto';
import {EventEmitter} from 'node:events';
import {prepareImageQualification,IMAGE} from '../tools/package6-targeted-upload-image-qualification.mjs';
import {buildTargetedUploadCorrectionSource} from '../tools/package6-targeted-upload-correction-source.mjs';

const prepared=prepareImageQualification();
const source=buildTargetedUploadCorrectionSource().files;
async function probe(change={}) {
  let requests=0;
  const data=new Map(Object.entries(source).map(([name,body])=>['/workspace/'+name,Buffer.from(body)]));
  for(const [name,version] of Object.entries(prepared.expected.dependencies)) data.set('/workspace/node_modules/'+name+'/package.json',Buffer.from(JSON.stringify({version})));
  if(change.file) data.set('/workspace/index.js',Buffer.from(source['index.js']+'\n'));
  if(change.dependency) data.set('/workspace/node_modules/firebase-admin/package.json',Buffer.from('{"version":"0.0.0"}'));
  const filesystem={lstatSync:file=>({isFile:()=>data.has(file),isSymbolicLink:()=>false,size:data.get(file)?.length??0}),
    readFileSync:file=>{if(!data.has(file))throw Error('missing');return data.get(file);},
    realpathSync:file=>change.escape?'/unapproved/package.json':file,
    statSync:file=>({size:data.get(file)?.length??0})};
  const transport={request:(options,onResponse)=>{
    requests++; assert.equal(options.hostname,'127.0.0.1');assert.equal(options.port,8080);assert.equal(options.method,'POST');
    const req=new EventEmitter();req.setTimeout=()=>{};req.destroy=error=>req.emit('error',error);
    req.end=body=>{
      assert.deepEqual(JSON.parse(body),{data:{}});
      queueMicrotask(()=>{const res=new EventEmitter();res.statusCode=change.http?200:400;res.destroy=()=>{};onResponse(res);
        res.emit('data',Buffer.from(JSON.stringify({error:{status:'FAILED_PRECONDITION',message:change.message?'Unexpected':'Secure upload is unavailable.'}})));res.emit('end');});
    };return req;
  }};
  const result=await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error('TEST_PROBE_DID_NOT_FINISH')),1000);
    const done=value=>{clearTimeout(timer);resolve(value);};
    const process={version:change.node?'v26.13.0':'v22.23.5',env:{PAL_IMAGE_EXPECTED:Buffer.from(JSON.stringify(prepared.expected)).toString('base64'),PAL_P6_UPLOAD_ACTIVATION_MODE:change.activation?'enabled':'disabled'}};
    vm.runInNewContext(prepared.probe,{Buffer,process,console:{log:value=>done(JSON.parse(value)),error:value=>done(value)},
      require:name=>({'node:fs':filesystem,'node:path':path.posix,'node:crypto':crypto,'node:http':transport}[name]??(()=>{throw Error('UNEXPECTED_MODULE');})())},{timeout:1000});
  });return {result,requests};
}

test('actual generated source manifest and package versions admit one disabled HTTP response in an injected model',async()=>{
  const {result,requests}=await probe();assert.equal(requests,1);assert.equal(result.sourceFiles,11);
  assert.equal(result.disabledUploadDenied,true);assert.equal(result.liveUploadQualified,false);
});

test('changed source, dependency, runtime, dependency location and activation fail before HTTP; wrong HTTP cannot pass',async()=>{
  for(const change of [{file:true},{dependency:true},{node:true},{escape:true},{activation:true}]){
    const outcome=await probe(change);assert.equal(outcome.result,'PAL_IMAGE_QUALIFICATION_DENIED');assert.equal(outcome.requests,0);
  }
  for(const change of [{http:true},{message:true}]){const outcome=await probe(change);assert.equal(outcome.result,'PAL_IMAGE_QUALIFICATION_DENIED');assert.equal(outcome.requests,1);}
});

test('qualification submits no source or image publication and constrains the candidate to one isolated startup',()=>{
  const cfg=prepared.configuration;assert.equal(cfg.steps.length,1);assert.equal(cfg.timeout,'600s');
  for(const key of ['source','images','secrets','availableSecrets'])assert.equal(Object.hasOwn(cfg,key),false);
  assert.match(cfg.steps[0].name,/@sha256:dccbdf9b/);assert.ok(prepared.worker.includes(IMAGE));
  assert.equal(cfg.steps[0].script.includes('$'),false);
  const encoded=cfg.steps[0].script.match(/^printf '%s' '([A-Za-z0-9+/=]+)'/m)?.[1];
  assert.equal(Buffer.from(encoded,'base64').toString(),prepared.worker);
  for(const flag of ['--network none','--read-only','--cap-drop ALL','--security-opt no-new-privileges','--restart no','--memory 512m','--pids-limit 128'])assert.ok(prepared.worker.includes(flag));
  assert.doesNotMatch(prepared.worker,/docker (?:push|build|restart|rm|system prune)|--privileged|--publish|--mount|--volume|--env-file/);
  assert.equal((prepared.worker.match(/docker create /g)||[]).length,1);assert.equal((prepared.worker.match(/docker start /g)||[]).length,1);
  assert.equal(prepared.executionApproved,false);assert.equal(prepared.deploymentReady,false);
  const supervisor=prepared.files.find(f=>f.name==='candidate-build.sh').bytes.toString();
  assert.doesNotMatch(supervisor,/storage\.googleapis\.com|source\.tar\.gz|--approve-align-r05|__PAL_/);
  assert.match(supervisor,/\.steps\[\]\|\{id,name,script\}/);assert.match(supervisor,/IMAGE_QUALIFICATION_NOT_CONFIRMED/);
  assert.match(supervisor,/CANCELLATION_OUTCOME_UNCONFIRMED/);assert.match(supervisor,/TERMINAL_STATE_UNCONFIRMED/);
  assert.ok(supervisor.includes("$'build.json\\ncandidate-build.sh\\noffline-check.sh'"));
  assert.equal((supervisor.match(/if \[\[ "\$\{BASH_SOURCE\[0\]\}"/g)||[]).length,1);
  assert.equal(prepared.files.length,3);
});
