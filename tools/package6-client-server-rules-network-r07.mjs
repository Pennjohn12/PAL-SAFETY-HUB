// Process-local containment for the separately approved matrix. No OS/network
// setting is changed; no socket/process is created by installing these hooks.
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import dgram from 'node:dgram';
import child from 'node:child_process';
import workers from 'node:worker_threads';
import {syncBuiltinESMExports} from 'node:module';
const ports=new Set([8097,9201]);
// grpc-js constructs this even for literal IPs. Never construct a native
// c-ares resolver: only the inert object exists, and every DNS operation denies.
export function inertResolverConstructor(original,deny){
  const prototype=Object.create(null);
  for(let p=original.prototype;p&&p!==Object.prototype;p=Object.getPrototypeOf(p)){
    for(const name of Reflect.ownKeys(p)){
      if(name==='constructor')continue;
      Object.defineProperty(prototype,name,{value:deny,configurable:true});
    }
  }
  for(const name of ['resolve','resolve4','resolve6','resolveAny','resolveCaa','resolveCname','resolveMx','resolveNaptr','resolveNs','resolvePtr','resolveSoa','resolveSrv','resolveTxt','resolveTlsa','reverse','setServers','setLocalAddress','getServers'])
    Object.defineProperty(prototype,name,{value:deny,configurable:true});
  Object.defineProperty(prototype,'cancel',{value:()=>{},configurable:true});
  Object.freeze(prototype);
  function Resolver(...args){
    if(!new.target||args.length)return deny();
    return new Proxy(Object.freeze(Object.create(prototype)),{
      get(target,key){if(Object.hasOwn(prototype,key))return prototype[key];return deny();},
      set:()=>deny(),defineProperty:()=>deny(),deleteProperty:()=>deny(),setPrototypeOf:()=>deny()
    });
  }
  Resolver.prototype=prototype;
  return Object.freeze(Resolver);
}
const field=(value,key)=>{const d=Object.getOwnPropertyDescriptor(value??{},key);return d&&Object.hasOwn(d,'value')?d.value:undefined;};
export function permittedMatrixSocket(args){
  let a=args;if(Array.isArray(a[0]))a=a[0];const first=a[0];
  if(first&&typeof first==='object'){
    if(![null,Object.prototype].includes(Object.getPrototypeOf(first)))return false;
    if(Reflect.ownKeys(first).some(key=>!Object.hasOwn(Object.getOwnPropertyDescriptor(first,key),'value')))return false;
    if(['path','fd','lookup'].some(key=>field(first,key)!==undefined))return false;
  }
  const host=first&&typeof first==='object'?field(first,'host'):typeof a[1]==='string'?a[1]:undefined;
  const port=first&&typeof first==='object'?field(first,'port'):first;
  if(first&&typeof first==='object'&&(field(first,'path')!==undefined||field(first,'fd')!==undefined))return false;
  return host==='127.0.0.1'&&(typeof port==='number'||typeof port==='string'&&/^(8097|9201)$/.test(port))&&ports.has(Number(port));
}
export function permittedMatrixUrl(input){
  try{const value=typeof input==='string'||input instanceof URL?input:input?.url;const url=new URL(value);
    return url.protocol==='http:'&&url.hostname==='127.0.0.1'&&ports.has(Number(url.port))&&!url.username&&!url.password;
  }catch{return false;}
}
export function installSameVersionNetworkGuard(injected){
  const p=injected??{net,tls,dns,dgram,child,workers,global:globalThis,sync:syncBuiltinESMExports};
  const patches=[];let blocks=0,closed=false;
  const deny=()=>{blocks++;throw Error('P6_LOCAL_NETWORK_DENIED');};
  const replace=(object,name,make)=>{const descriptor=Object.getOwnPropertyDescriptor(object,name);if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function')throw Error('P6_LOCAL_NETWORK_HOOK_SHAPE');
    const wrapper=make(descriptor.value);Object.defineProperty(object,name,{...descriptor,value:wrapper});patches.push({object,name,descriptor,wrapper});};
  function close(){if(closed)return;let changed=false;
    for(const patch of patches.reverse()){if(Object.getOwnPropertyDescriptor(patch.object,patch.name)?.value!==patch.wrapper)changed=true;Object.defineProperty(patch.object,patch.name,patch.descriptor);}
    closed=true;p.sync();if(changed)throw Error('P6_LOCAL_NETWORK_HOOK_CHANGED');
  }
  try{
    replace(p.net.Socket.prototype,'connect',original=>function(...args){if(!permittedMatrixSocket(args))return deny();return Reflect.apply(original,this,args);});
    replace(p.net.Server.prototype,'listen',()=>deny);
    for(const name of ['connect','createSecureContext'])replace(p.tls,name,()=>deny);
    replace(p.dgram,'createSocket',()=>deny);
    for(const name of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'])replace(p.child,name,()=>deny);
    replace(p.workers,'Worker',()=>function(){return deny();});
    for(const object of [p.dns,p.dns.promises])if(typeof object?.Resolver==='function')replace(object,'Resolver',original=>inertResolverConstructor(original,deny));
    replace(p.dns,'lookup',()=>function(host,options,callback){
      if(host!=='127.0.0.1')return deny();if(typeof options==='function'){callback=options;options={};}
      if(typeof callback!=='function')return deny();
      if(options?.all)queueMicrotask(()=>callback(null,[{address:host,family:4}]));else queueMicrotask(()=>callback(null,host,4));
    });
    for(const name of Object.keys(p.dns))if(/^resolve|^reverse$|^lookupService$|^setServers$/.test(name)&&typeof p.dns[name]==='function')replace(p.dns,name,()=>deny);
    if(p.dns.promises){
      replace(p.dns.promises,'lookup',()=>async(host,options)=>{if(host!=='127.0.0.1')return deny();return options?.all?[{address:host,family:4}]:{address:host,family:4};});
      for(const name of Object.keys(p.dns.promises))if(/^resolve|^reverse$|^lookupService$|^setServers$/.test(name)&&typeof p.dns.promises[name]==='function')replace(p.dns.promises,name,()=>deny);
    }
    if(typeof p.global.fetch==='function')replace(p.global,'fetch',original=>function(input,options){if(!permittedMatrixUrl(input))return deny();return Reflect.apply(original,this,[input,{...options,redirect:'error'}]);});
    p.sync();return {close,blocked:()=>blocks};
  }catch(error){close();throw error;}
}
