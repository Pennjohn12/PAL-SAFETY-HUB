// Closed synthetic DNS API. Construction performs no native DNS operation.
// grpc-js constructs promises.Resolver even for a literal IP endpoint.
export function installCurrentRecoveryDnsGuard(dns){
  const denied=()=>{throw Error('P8_CURRENT_RECOVERY_DNS_DENIED');};
  const methods=[...new Set(['resolve','resolve4','resolve6','resolveAny','resolveCaa','resolveCname','resolveMx','resolveNaptr','resolveNs','resolvePtr','resolveSoa','resolveSrv','resolveTxt','reverse',
    ...Object.keys(dns).filter(k=>/^resolve|^reverse/.test(k)),...Object.keys(dns.promises).filter(k=>/^resolve|^reverse/.test(k))])];
  class ClosedResolver {
    constructor(options){if(options!==undefined)denied();}
    cancel(){}
    getServers(){return [];}
    setServers(){denied();}
    setLocalAddress(){denied();}
  }
  class ClosedPromiseResolver extends ClosedResolver {}
  for(const method of methods){
    Object.defineProperty(ClosedResolver.prototype,method,{value:denied});
    Object.defineProperty(ClosedPromiseResolver.prototype,method,{value:async()=>denied()});
    dns[method]=denied;dns.promises[method]=async()=>denied();
  }
  dns.Resolver=ClosedResolver;dns.promises.Resolver=ClosedPromiseResolver;
  dns.setServers=denied;dns.getServers=()=>[];dns.promises.setServers=denied;dns.promises.getServers=()=>[];
  const local=(host,options)=>{
    if(!['localhost','127.0.0.1'].includes(host))denied();
    if(options?.all)return [{address:'127.0.0.1',family:4}];
    return {address:'127.0.0.1',family:4};
  };
  dns.lookup=(host,options,callback)=>{
    const cb=typeof options==='function'?options:callback;if(typeof cb!=='function')denied();
    const result=local(host,options);if(Array.isArray(result))cb(null,result);else cb(null,result.address,result.family);
  };
  dns.promises.lookup=async(host,options)=>local(host,options);
  dns.lookupService=denied;dns.promises.lookupService=async()=>denied();
  return Object.freeze({nativeResolverConstructed:false,externalDnsAllowed:false,syntheticLiteralLookupOnly:true});
}
