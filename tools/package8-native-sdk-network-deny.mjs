// Permanent child-process API deny hooks, installed BEFORE any external SDK.
// Unit ports are synthetic; this is not OS/wire-level noncontact attestation.
export function installNativeSdkNetworkDeny(slots){
  if(!Array.isArray(slots)||slots.length<1||slots.length>80)throw Error('NATIVE_SDK_NETWORK_GUARD_DENIED');
  let blocked=0;
  const deny=function(){blocked++;throw Error('NATIVE_SDK_NETWORK_OR_PROCESS_DENIED');};
  for(const {owner,key} of slots){
    if(!owner||typeof key!=='string'||typeof owner[key]!=='function')throw Error('NATIVE_SDK_NETWORK_GUARD_DENIED');
    Object.defineProperty(owner,key,{value:deny,configurable:false,writable:false});
    if(owner[key]!==deny)throw Error('NATIVE_SDK_NETWORK_GUARD_DENIED');
  }
  return Object.freeze({blocked:()=>blocked});
}
