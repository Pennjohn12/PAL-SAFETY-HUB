// Source-only direct-host boundary. No native hooks, sockets, listeners, SDKs,
// child processes or workers are created by this builder or generated import.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareDocumentIntakeServerNetworkSource} from './package6-document-intake-runtime-network-source.mjs';
const hash=value=>createHash('sha256').update(value).digest('hex');
const inputPin='9c3db2e225c6e1967f5a75c3507e35b972e39b062c7b701b7496618fa2b0958e';
const sourcePin='96c33c50640cbb1bd3bcf3c66a01d21d8b04e6565b84d82a3dc6c48e889fda55';
const denied=()=>{throw Error('P6_JOURNEY_NATIVE_NETWORK_SOURCE_DENIED');};
function once(source,a,b){if(source.split(a).length!==2)denied();return source.replace(a,()=>b);}
export function prepareDocumentJourneyNativeNetworkSource({startedAtMs},read=()=>fs.readFileSync(new URL('./package6-document-intake-runtime-network-source.mjs',import.meta.url)),build=prepareDocumentIntakeServerNetworkSource){
  const input=read();if(!Buffer.isBuffer(input)||hash(input)!==inputPin)denied();
  const prior=build({startedAtMs});if(hash(prior.source)!==sourcePin||prior.manifest.sourceSha256!==sourcePin)denied();
  let source=prior.source;
  const begin=source.indexOf('const expected='),end=source.indexOf('\nconst install=',begin);if(begin<0||end<begin)denied();source=source.slice(0,begin)+source.slice(end+1);
  source=once(source,'function installGuard(ports,expected,isProxy,nativeCreateServer)','function installGuard(ports,isProxy)');
  source=once(source,'const sockets=new Set(),seenSockets=new Set();let listener=null,listenerStarted=false,listenerClosed=false;','const sockets=new Set(),seenSockets=new Set();');
  source=once(source,'let blocked=0,next=0,active=false,closed=false','let blocked=0,closed=false');
  source=once(source,"P6_INTAKE_SERVER_NETWORK_DENIED","P6_JOURNEY_NATIVE_NETWORK_DENIED");
  source=once(source,"  if(typeof nativeCreateServer!=='function'||isProxy(nativeCreateServer))return deny();\n",'');
  const createStart=source.indexOf('  function createServer(app){'),createEnd=source.indexOf('\n  function own(',createStart);if(createStart<0||createEnd<createStart)denied();source=source.slice(0,createStart)+source.slice(createEnd+1);
  source=once(source,'seenSockets.size>=22','seenSockets.size>=327');
  source=once(source,'if(active||sockets.size||listenerStarted&&!listenerClosed)return deny();','if(sockets.size)return deny();');
  const listenStart=source.indexOf("    replace(own(own(net,'Server'),'prototype'),'listen',original=>function(...args){"),listenEnd=source.indexOf("\n    for(const name of ['connect','createSecureContext'])",listenStart);
  if(listenStart<0||listenEnd<listenStart)denied();source=source.slice(0,listenStart)+"    replace(own(own(net,'Server'),'prototype'),'listen',forbidden);"+source.slice(listenEnd);
  source=once(source,'trackSocket(this);return Reflect.apply(original,this,args);','trackSocket(this);assertCurrent();return Reflect.apply(original,this,args);');
  source=once(source,'return Object.freeze({createServer,assertCurrent,assertComplete(){assertCurrent();if(!listenerStarted||!listenerClosed||sockets.size)return deny();return true;},close,',
    'return Object.freeze({assertCurrent,assertComplete(){assertCurrent();if(sockets.size)return deny();return true;},close,');
  source=once(source,'openSockets:sockets.size,listenerStarted,listenerClosed,active,blocked','openSockets:sockets.size,listeners:0,blocked');
  source=once(source,'export function installDocumentIntakeServerNetworkGuard({ports,createServer}){return install(ports,expected,types.isProxy,createServer);}',
    'export function installDocumentJourneyNativeNetworkGuard({ports}){return install(ports,types.isProxy);}');
  return Object.freeze({source,manifest:Object.freeze({scope:'DIRECT_HOST_LOOPBACK_FIRESTORE_ONLY_SOURCE',sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),
    priorSourceSha256:sourcePin,inputSha256:inputPin,connectHost:'127.0.0.1',connectPort:8095,maxConnectionAttempts:327,listeners:0,httpCreateServerPort:false,
    actorCallOptionCeiling:7,canonicalCallOptionCeiling:320,
    connectionCapBasis:'Upper connection ceiling only: actor seven call options plus canonical 320. Not an observed connection count, proof of no reconnect, or expansion of either operation budget.',
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,transportShutdownProven:false})});
}
