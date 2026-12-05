'use strict';
// INACTIVE connected server factory. No imports of native SDK/network modules,
// initialization, listener, registration or timer at module import.
const {createScannerCertificateHttpsCandidate}=require('./scanner-certificate-https-candidate');
const {createScannerOidcProviderCandidate}=require('./scanner-oidc-provider-candidate');
const {createInitialScanPrivateHttpCandidate}=require('./initial-scan-private-http-candidate');
function createInitialScanServerCandidate(options){
  const keys=['onRequest','serviceAccount','OAuth2Client','httpsRequest','setTimer','clearTimer','createProcessor','readAudience','readScannerPrincipal','readActivationMode','readProjectId','now','Timestamp'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)throw Error('P6_SCAN_SERVER_PORTS_DENIED');
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))throw Error('P6_SCAN_SERVER_PORTS_DENIED');p[key]=d.value;}
  const certificates=createScannerCertificateHttpsCandidate({httpsRequest:p.httpsRequest,setTimer:p.setTimer,clearTimer:p.clearTimer});
  const verifier=createScannerOidcProviderCandidate({OAuth2Client:p.OAuth2Client,requestCertificates:certificates.requestCertificates,
    readAudience:p.readAudience,readScannerPrincipal:p.readScannerPrincipal,readActivationMode:p.readActivationMode,readProjectId:p.readProjectId,now:p.now});
  return createInitialScanPrivateHttpCandidate({onRequest:p.onRequest,serviceAccount:p.serviceAccount,runtimeOptions:{
    createProcessor:p.createProcessor,verifyRequest:verifier.verifyRequest,readScannerPrincipal:p.readScannerPrincipal,
    readActivationMode:p.readActivationMode,readProjectId:p.readProjectId,now:p.now,Timestamp:p.Timestamp}});
}
module.exports={createInitialScanServerCandidate};
// Actual host must supply pinned real OAuth2Client, node:https and timers,
// current trusted audience/principal, and reviewed same-app queue processor.
// Neither this composition nor injected models prove native cryptography,
// TLS/limits, active registration, effective IAM or end-to-end acceptance.
