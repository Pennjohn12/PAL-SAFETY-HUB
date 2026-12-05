// Exact isolated candidate graph only; no SDK or manager import/execution.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {lockedGraph,parsePackageSection,requestAdvisories,summarizeAdvisories,failureSummary} from './package8-browser-sdk-advisory-check.mjs';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-browser-grpc-probe-r01';
const hash=body=>createHash('sha256').update(body).digest('hex');
export function validateCandidateGraph(graph,baseline){
  const expected={...baseline,'@grpc/grpc-js':['1.14.5'],'@grpc/proto-loader':['0.7.15','0.8.1'],'@js-sdsl/ordered-map':['4.4.2']};
  const sorted=Object.fromEntries(Object.keys(expected).sort().map(key=>[key,expected[key]]));
  if(JSON.stringify(graph)!==JSON.stringify(sorted)||Object.keys(graph).length!==87
    ||Object.values(graph).reduce((n,row)=>n+row.length,0)!==88)throw Error('P8_BROWSER_CANDIDATE_GRAPH_DENIED');
  return graph;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  let stage='ARGUMENTS';
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-isolated-candidate-audit')throw Error();
    stage='ENVIRONMENT';
    for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NPM_TOKEN','NODE_AUTH_TOKEN'])
      if(process.env[key])throw Error();
    stage='NODE_PIN';const binary=fs.readFileSync(process.execPath);
    if(process.version!=='v22.23.2'||binary.length!==86997320
      ||hash(binary)!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')throw Error();
    stage='LOCK_GRAPH';
    const baseline=lockedGraph(fs.readFileSync(new URL('../tests/security-emulator/pnpm-lock.yaml',import.meta.url)));
    const file=path.join(ROOT,'candidate/pnpm-lock.yaml'),receipt=JSON.parse(fs.readFileSync(path.join(ROOT,'resolved-lock-receipt.json'),'utf8'));
    const relative=path.relative(fs.realpathSync(ROOT),fs.realpathSync(file));
    if(!relative||path.isAbsolute(relative)||relative.startsWith('..')||fs.lstatSync(file).isSymbolicLink()||fs.statSync(file).size>100000)throw Error();
    const lock=fs.readFileSync(file);if(hash(lock)!==receipt.candidateLockSha256||receipt.packageVersions!==88)throw Error();
    const text=lock.toString('utf8'),start=text.indexOf('\npackages:\n'),end=text.indexOf('\nsnapshots:\n');
    if(start<0||end<=start)throw Error();
    const graph=validateCandidateGraph(parsePackageSection(text.slice(start+11,end)),baseline);
    stage='REQUEST';const body=await requestAdvisories(graph);stage='RESPONSE';
    const {lockSha256,...summary}=summarizeAdvisories(body,graph);
    console.log(JSON.stringify({scope:'ISOLATED_CANDIDATE_LOCK_NOT_ADOPTED_NOT_RUNTIME_COMPATIBILITY',candidateLockSha256:hash(lock),...summary}));
    if(summary.findings.length)process.exitCode=2;
  }catch(error){console.log(JSON.stringify(failureSummary(stage,error)));process.exitCode=1;}
}
