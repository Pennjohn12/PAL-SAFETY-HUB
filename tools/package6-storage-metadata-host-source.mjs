// SOURCE packaging only: no root/marker/files, SDK, child, timer or request.
// This closes the repository module graph, NOT the vendor SDK/Python graph.
import {createHash} from 'node:crypto';
import {buildP6ExistingNodeSupervisorQualification} from './package6-existing-node-supervisor-source.mjs';
import {P6_METADATA_SUPERVISOR_INPUTS} from './package6-storage-metadata-supervisor-qualification-source.mjs';
import {buildP6StorageMetadataToolAdmissionSource} from './package6-storage-metadata-tool-admission.mjs';
import {buildP6StorageMetadataNativeWorkerSource,P6_METADATA_WORKER_FAILURE_STAGES} from './package6-storage-metadata-native-worker-source.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
export const P6_METADATA_HOST_GRAPH=Object.freeze([
  ['package6-storage-target-metadata.mjs',6726,'4bf761c0b0dd551700fdcb993e3fc066a8491b3ac8402a44ac5774125aeb5f89'],
  ['package6-storage-metadata-worker-contract.mjs',3865,'b641127e344381a29acb961f2505491e79bd45c7e9d8bab1d6f416064a152146'],
  ['package6-storage-metadata-request-port.mjs',2559,'fc321cd63f3d26b6bc932db1226379474eaabec76a3819b1479e75189281a94b'],
  ['package6-storage-metadata-supervisor.mjs',8151,'13f7bd44fac06202b4bb5ebae5cc135a18444f3b2584b2eab00f805dbf511973'],
  ['package6-storage-metadata-worker-entry.mjs',4017,'8b8b872132ce560f7e69be48d02f4b50968db8a18c0a8194184a49caea2ef253'],
  ['package6-storage-metadata-session-environment.mjs',1767,'6f7026bd186c8a50703003a13a23937e6ca2dd1d9bc6661eb89fca11f8f59435'],
  ['package6-storage-metadata-command-port.mjs',3198,'5f51bd7d466aac2e458dc12d42b7e9dedd0411354caa75238ffea844f02da795'],
  ['package6-storage-metadata-command-executor.mjs',5611,'aeaa575e872b40f512ba97979ccca756555e6bea9d1b8e6829433178e4bdf61b'],
  ['package6-storage-metadata-command-worker.mjs',2098,'0b551cca33f414e451a2e57e90cc45a380be46eb3fa55f0c033652d6e845bd90']
].map(([name,bytes,sha256])=>Object.freeze({name,path:'tools/'+name,bytes,sha256})));
export const P6_METADATA_HOST_BUILD_INPUTS=Object.freeze([
  ['tools/package6-existing-node-supervisor-source.mjs',3568,'96d8fa94a7692126d37872f9fa8aa9c8764cb094266975bdef70a1da9f993e90'],
  ['tools/package6-storage-metadata-supervisor-qualification-source.mjs',8110,'85f53eb6f9745690c9ee79d04d02bcf0329412582236295e7022e42b00a7b159'],
  ['tools/package6-existing-private-node-check.mjs',4311,'892de59829a6d0fcc6d415c059496eff8ee221e26afa340e148d5569dd282fa8'],
  ['tools/package6-sdk-bootstrap-source.mjs',5671,'2a90ac78d8bc39b73dc56732d705e253c471bbaa309e61c8ee5369a2eb578233'],
  ['tools/package6-storage-metadata-tool-admission.mjs',4626,'c6b4ccc869a9e47ea8c7f91cd34e9b23660216e4d60e2ce495242a6f5710780b'],
  ['tools/package6-storage-metadata-native-worker-source.mjs',2921,'6aac2a5071a7615ce04fec0c28db52b6a4a680c800b8cb486c352432665c4fa2']
].map(([path,bytes,sha256])=>Object.freeze({path,bytes,sha256})));
const ROOT='/home/jvpanettiere/pal-p6-storage-target-metadata-worker-r01';
const OLD='/home/jvpanettiere/pal-p6-storage-target-metadata-node22-r01';
function replace(text,from,to){if(text.split(from).length!==2)throw 0;return text.replace(from,to);}
export function prepareP6StorageMetadataHostSources(sources){
  try{
    const pins=[...P6_METADATA_HOST_GRAPH,...P6_METADATA_SUPERVISOR_INPUTS,...P6_METADATA_HOST_BUILD_INPUTS];
    const required=new Set(pins.map(x=>x.path));
    if(!sources||Object.getPrototypeOf(sources)!==Object.prototype||Reflect.ownKeys(sources).length!==required.size)throw 0;
    const snapshot={};
    // Exact source bytes and own data fields; no caller paths or unknown graph.
    for(const path of required){
      const d=Object.getOwnPropertyDescriptor(sources,path);if(!d||!Object.hasOwn(d,'value')||!Buffer.isBuffer(d.value))throw 0;
      const bytes=Buffer.from(d.value),pin=pins.find(x=>x.path===path);
      if(bytes.length!==pin.bytes||hash(bytes)!==pin.sha256)throw 0;snapshot[path]=bytes;
    }
    const names=new Set(P6_METADATA_HOST_GRAPH.map(x=>x.name));
    const files=P6_METADATA_HOST_GRAPH.map(pin=>{
      const bytes=snapshot[pin.path],text=bytes.toString('utf8');
      // This is a check of these exact hashed, reviewed files, NOT a generic
      // JavaScript dependency parser. No module body is imported/evaluated.
      if(/\b(?:import\s*\(|require\s*\()/.test(text))throw 0;
      for(const match of text.matchAll(/^import [^\n]+ from '\.\/([^']+)';$/gm))if(!names.has(match[1]))throw 0;
      return Object.freeze({path:ROOT+'/'+pin.name,bytes:pin.bytes,sha256:pin.sha256,base64:bytes.toString('base64')});
    });
    for(const generated of [buildP6StorageMetadataToolAdmissionSource(),buildP6StorageMetadataNativeWorkerSource()]){
      files.push(Object.freeze({path:ROOT+'/'+generated.name,bytes:generated.bytes,sha256:generated.sha256,base64:generated.base64}));
    }
    const oldInputs=Object.fromEntries(P6_METADATA_SUPERVISOR_INPUTS.map(x=>[x.path,snapshot[x.path]]));
    const previous=buildP6ExistingNodeSupervisorQualification(oldInputs);
    const row=/const files=(\[.*\]);\n/.exec(previous.javascript);if(!row)throw 0;
    const native=JSON.parse(row[1]).find(x=>x.path===OLD+'/linux-ports.mjs');if(!native)throw 0;
    let ports=Buffer.from(native.base64,'base64').toString('utf8');
    if(Buffer.byteLength(ports)!==native.bytes||hash(Buffer.from(ports))!==native.sha256)throw 0;
    ports=replace(ports,OLD,ROOT);
    ports=replace(ports,"attempt:'node22-r01'","attempt:'worker-r01'");
    ports=replace(ports,'manifest.files.length!==3','manifest.files.length!==11');
    const expected=[ROOT+'/worker.mjs',...files.filter(x=>!x.path.endsWith('/worker.mjs')).map(x=>x.path)];
    ports=replace(ports,"const expected=[WORKER,ROOT+'/collector.mjs',ROOT+'/worker-contract.mjs'];",'const expected='+JSON.stringify(expected)+';');
    ports=replace(ports,'spawn(P6_METADATA_LINUX_NODE.path,[WORKER],',"spawn(P6_METADATA_LINUX_NODE.path,[WORKER,'--approved-p6-storage-target-metadata'],");
    ports=replace(ports,'leaderExited=false,groupEstablished=false;','leaderExited=false,groupEstablished=false,stageExitCode=null;');
    ports=replace(ports,'leaderExited=true;events.exit(code);','leaderExited=true;stageExitCode=code;events.exit(code);');
    const diagnostic=`diagnostic:()=>{const exitCode=Number.isInteger(stageExitCode)&&stageExitCode>=0&&stageExitCode<=255?stageExitCode:null;const found=${JSON.stringify(Object.entries(P6_METADATA_WORKER_FAILURE_STAGES))}.find(row=>row[1]===exitCode);return Object.freeze({exitCode,stage:exitCode===0?'COMPLETE':found?found[0]:exitCode===null?'NOT_OBSERVED':'UNCLASSIFIED_EXIT'});},`;
    ports=replace(ports,'return Object.freeze({preflight,now:', 'return Object.freeze({preflight,'+diagnostic+'now:');
    ports=replace(ports,'workerPid:Number.isSafeInteger(child?.pid)?child.pid:null,sourcePins:manifest.files,',
      'workerPid:Number.isSafeInteger(child?.pid)?child.pid:null,workerExitCode:Number.isInteger(stageExitCode)&&stageExitCode>=0&&stageExitCode<=255?stageExitCode:null,sourcePins:manifest.files,');
    ports=replace(ports,'snapshot(P6_METADATA_LINUX_NODE,undefined);','snapshot(P6_METADATA_LINUX_NODE,uid);');
    ports=replace(ports,'a.mtimeNs!==b.mtimeNs||fs.realpathSync(pin.path)',
      'a.mtimeNs!==b.mtimeNs||a.ctimeNs!==b.ctimeNs||a.uid!==b.uid||a.mode!==b.mode||fs.realpathSync(pin.path)');
    ports=replace(ports,'  // Required worker pin is intentionally absent from current repository: no\n  // invocation can be prepared until credential-worker source is completed.',
      '  // Exact current worker/source pins are supplied by the reviewed parent.\n  // Source preparation is not execution or credential/API approval.');
    const bytes=Buffer.from(ports);
    return Object.freeze({root:ROOT,files:Object.freeze(files),buildInputs:P6_METADATA_HOST_BUILD_INPUTS,
      nativePorts:Object.freeze({path:ROOT+'/linux-ports.mjs',bytes:bytes.length,sha256:hash(bytes),base64:bytes.toString('base64')}),
      requiredWorkerPins:Object.freeze(expected),executionReady:false,rootObservedAbsent:false,
      missing:Object.freeze(['EXACT_PARENT_RUNNER_AND_FRESH_ROOT_EVIDENCE_SCOPE','UNRUN_CURRENT_VENDOR_TOOL_AND_NATIVE_WORKER_QUALIFICATION']),
      qualification:'NEW_CANDIDATE_UNRUN_HISTORICAL_SUPERVISOR_PASS_NOT_INHERITED'});
  }catch{throw Error('P6_METADATA_HOST_SOURCE_DRIFT');}
}
// The emitted worker/admission remain DATA. No command, runtime root or consumed
// marker is created; exact runner/review/approval must precede an invocation.
