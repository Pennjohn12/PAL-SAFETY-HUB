// Source-only specialization of the existing guarded client/matrix boundary.
// No native hooks, SDK, listener, connection or process are created here.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {prepareDocumentServerClientNetworkSource} from './package6-document-server-client-network-source.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const pins=Object.freeze({
  'package6-document-server-client-network-source.mjs':'8627ebec2835bc1c8776e375c2d0ad1267a9f51871182c8903bdb84250e51540',
  'package6-client-server-rules-network-r07.mjs':'e351a58f659dd3192146a2f2b661224a3c2947f642e7e5659bfd9b0f465bf3e1'
});
const denied=()=>{throw Error('P6_INTAKE_SERVER_NETWORK_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)denied();return source.replace(before,()=>after);}
export function prepareDocumentIntakeServerNetworkSource({startedAtMs}){
  const inputs=Object.fromEntries(Object.entries(pins).map(([name,pin])=>{
    const bytes=fs.readFileSync(new URL(name,import.meta.url));if(hash(bytes)!==pin)denied();return[name,bytes.toString('utf8')];
  }));
  const original=inputs['package6-client-server-rules-network-r07.mjs'];
  const from=original.indexOf('export function inertResolverConstructor'),to=original.indexOf('\nconst field=',from);
  if(from<0||to<from)denied();const inert=original.slice(from,to).replace('export function','function');
  let source=prepareDocumentServerClientNetworkSource({startedAtMs}).source;
  source=once(source,"import {types} from 'node:util';", "import {types} from 'node:util';\n"+inert);
  source=once(source,'function installGuard(ports,expected,isProxy)', 'function installGuard(ports,expected,isProxy,nativeCreateServer)');
  source=once(source,'const patches=[],anchors=[];', `const sockets=new Set(),seenSockets=new Set();let listener=null,listenerStarted=false,listenerClosed=false;
  const patches=[],anchors=[];`);
  source=once(source,"const error=()=>Error('P6_DOCUMENT_CLIENT_NETWORK_DENIED');", "const error=()=>Error('P6_INTAKE_SERVER_NETWORK_DENIED');");
  source=once(source,'const deny=()=>{blocked++;throw error();};',`const deny=()=>{blocked++;throw error();};
  if(typeof nativeCreateServer!=='function'||isProxy(nativeCreateServer))return deny();
  function inherited(object,key){
    for(let i=0;object!==null&&i<8;i++,object=Object.getPrototypeOf(object)){
      if(!object||isProxy(object))return deny();const d=Object.getOwnPropertyDescriptor(object,key);
      if(d){if(!Object.hasOwn(d,'value'))return deny();return d.value;}
    }return deny();
  }
  function trackSocket(socket){
    if(!socket||isProxy(socket)||seenSockets.has(socket)||seenSockets.size>=22)return deny();
    const once=inherited(socket,'once');if(typeof once!=='function')return deny();
    seenSockets.add(socket);sockets.add(socket);Reflect.apply(once,socket,['close',()=>sockets.delete(socket)]);
  }
  function createServer(app){
    assertCurrent();if(listener||typeof app!=='function'||isProxy(app))return deny();
    listener=Reflect.apply(nativeCreateServer,undefined,[app]);
    const once=inherited(listener,'once');if(typeof once!=='function')return deny();
    Reflect.apply(once,listener,['close',()=>{listenerClosed=true;}]);return listener;
  }`);
  source=once(source,'if(active)return deny();','if(active||sockets.size||listenerStarted&&!listenerClosed)return deny();');
  source=once(source,'if(!active)return deny();let a=args;','let a=args;');
  source=once(source,"port===8099||port==='8099'","port===8095||port==='8095'");
  source=once(source,'assertCurrent();socket(args);return Reflect.apply(original,this,args);',
    'assertCurrent();socket(args);trackSocket(this);return Reflect.apply(original,this,args);');
  source=once(source,"replace(own(own(net,'Server'),'prototype'),'listen',forbidden);",`replace(own(own(net,'Server'),'prototype'),'listen',original=>function(...args){
      assertCurrent();if(this!==listener||listenerStarted||args.length!==1)return deny();
      const options=plain(args[0],['host','port','exclusive']);
      if(own(options,'host')!=='127.0.0.1'||own(options,'port')!==8099||own(options,'exclusive')!==true)return deny();
      listenerStarted=true;return Reflect.apply(original,this,args);
    });`);
  source=once(source,"replace(object,'Resolver',forbidden);", "replace(object,'Resolver',original=>inertResolverConstructor(original,deny));");
  const literalLookup="if(!active||host!=='127.0.0.1')return deny();";
  if(source.split(literalLookup).length!==3)denied();
  source=source.split(literalLookup).join("if(host!=='127.0.0.1')return deny();");
  const fetchStart=source.indexOf("    replace(own(p,'global'),'fetch',original=>async function(input,options){"),fetchEnd=source.indexOf('\n    sync();assertCurrent();',fetchStart);
  if(fetchStart<0||fetchEnd<fetchStart)denied();source=source.slice(0,fetchStart)+"    replace(own(p,'global'),'fetch',forbidden);"+source.slice(fetchEnd);
  source=once(source,'return Object.freeze({assertCurrent,assertComplete(){assertCurrent();if(active||next!==expected.length)return deny();return true;},close,',
    'return Object.freeze({createServer,assertCurrent,assertComplete(){assertCurrent();if(!listenerStarted||!listenerClosed||sockets.size)return deny();return true;},close,');
  source=once(source,'({sent:next,active,blocked,closed,restored,restorationAttempted,unsafe:blocked>0,total:expected.length,',
    '({connectionAttempts:seenSockets.size,openSockets:sockets.size,listenerStarted,listenerClosed,active,blocked,closed,restored,restorationAttempted,unsafe:blocked>0,');
  source=once(source,'export function installDocumentServerClientNetworkGuard({ports}){return install(ports,expected,types.isProxy);}',
    'export function installDocumentIntakeServerNetworkGuard({ports,createServer}){return install(ports,expected,types.isProxy,createServer);}');
  return Object.freeze({source,manifest:Object.freeze({scope:'SERVER_LOOPBACK_SOURCE_ONLY',sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),inputs:pins,
    connectHost:'127.0.0.1',connectPort:8095,maxConnectionAttempts:22,listenerHost:'127.0.0.1',listenerPort:8099,listeners:1,
    connectionCapBasis:'At most22 transport call options in the finite intake contract; this is a ceiling, not an observed native connection count or no-reconnect proof.',
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,transportShutdownProven:false})});
}
