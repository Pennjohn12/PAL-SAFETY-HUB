import {LOOPBACK_NATIVE_STAGES} from '../../tools/package8-loopback-result-contract.mjs';
export const SHA='a'.repeat(64);
export const PASS='P8_LOOPBACK_DOM_PASS|SYNTHETIC_AUTH_RPC|10_STAGES|NO_SDK|NO_ACTIVATION';
export const evidence=()=>({artifactSha256:SHA,origin:'http://127.0.0.1:41937/pal-native-dom-r02.html',elapsedMs:1000,
  page:{status:'PASS',text:PASS,stages:[...LOOPBACK_NATIVE_STAGES],failed:false,finished:true,networkAttempts:0,violations:0},
  server:{claimCount:1,servedCount:1,unexpectedRequestCount:0,host:'127.0.0.1',port:41937,family:'IPv4',shutdownVerified:true}});
