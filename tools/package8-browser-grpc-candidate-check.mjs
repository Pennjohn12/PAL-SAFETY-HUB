// Preparation only: two distinct package-only advisory requests after approval.
// This never installs, changes a lockfile, imports an SDK or chooses an override.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {lockedGraph,requestAdvisories,summarizeAdvisories,failureSummary} from './package8-browser-sdk-advisory-check.mjs';
export const GRPC_CANDIDATES=Object.freeze(['1.14.5','1.14.6']);
export async function checkGrpcCandidates({transport,emit=()=>{}}={}){
  const results=[];
  for(const version of GRPC_CANDIDATES){
    const graph={'@grpc/grpc-js':[version]};let stage='REQUEST';
    try{
      const body=await requestAdvisories(graph,transport);stage='RESPONSE';
      const summary=summarizeAdvisories(body,graph);
      const result={scope:'CANDIDATE_PACKAGE_ONLY_NOT_INSTALLED_NOT_FULL_GRAPH_OR_COMPATIBILITY',
        candidateVersion:version,status:summary.status,requestSha256:summary.requestSha256,responseSha256:summary.responseSha256,
        counts:summary.counts,findings:summary.findings};
      results.push(result);emit(result);
    }catch(error){
      const result={scope:'CANDIDATE_PACKAGE_ONLY_NOT_INSTALLED_NOT_FULL_GRAPH_OR_COMPATIBILITY',
        candidateVersion:version,...failureSummary(stage,error)};
      results.push(result);emit(result);
      return {completed:false,results}; // No retry or second request after failure.
    }
  }
  return {completed:true,results};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    if(process.argv.length!==3||process.argv[2]!=='--approved-two-candidate-reads')throw Error();
    for(const key of ['NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED',
      'GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','NPM_TOKEN','NODE_AUTH_TOKEN'])
      if(process.env[key])throw Error();
    const binary=fs.readFileSync(process.execPath);
    if(process.version!=='v22.23.2'||binary.length!==86997320
      ||createHash('sha256').update(binary).digest('hex')!=='0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4')throw Error();
    const baseline=lockedGraph(fs.readFileSync(new URL('../tests/security-emulator/pnpm-lock.yaml',import.meta.url)));
    if(JSON.stringify(baseline['@grpc/grpc-js'])!=='["1.9.16"]')throw Error();
    const result=await checkGrpcCandidates({emit:row=>console.log(JSON.stringify(row))});
    if(!result.completed)process.exitCode=1;
  }catch{console.log('P8_GRPC_CANDIDATE_PREFLIGHT_DENIED');process.exitCode=1;}
}
