// Pure injected-port guard. Installation in a future isolated test process must
// precede SDK evaluation. Not an OS firewall or wire-level noncontact proof.
export function installFirestoreLoopbackConnectGuard(prototype){
  const descriptor=prototype&&Object.getOwnPropertyDescriptor(prototype,'connect');
  if(!descriptor||typeof descriptor.value!=='function'||!descriptor.configurable)throw Error('FIRESTORE_CONNECT_GUARD_DENIED');
  const original=descriptor.value,denials=new WeakSet();let blocked=0;
  const deny=()=>{blocked++;const error=Error('FIRESTORE_NONLOOPBACK_CONNECT_DENIED');denials.add(error);throw error;};
  const own=(o,k)=>{const d=o&&Object.getOwnPropertyDescriptor(o,k);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;};
  function connect(...args){
    try{
      let options,callback=null;
      if(args.length===1&&Array.isArray(args[0])){ // Node22 normalized [options,callback].
        if(own(args[0],'length')!==2)return deny();options=own(args[0],'0');callback=own(args[0],'1');
      }else if(args.length>=1&&args.length<=2&&args[0]&&typeof args[0]==='object'){
        options=args[0];callback=args.length===2?args[1]:null;
      }else if(args.length>=2&&args.length<=3){
        options={port:args[0],host:args[1]};callback=args.length===3?args[2]:null;
      }else return deny();
      if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==2)return deny();
      if(own(options,'host')!=='127.0.0.1'||own(options,'port')!==8095||!(callback===null||typeof callback==='function'))return deny();
      // Reconstruct rather than pass through mutable/custom normalization,
      // getters, lookup overrides, Unix pipes or an injected file descriptor.
      return original.call(this,{host:'127.0.0.1',port:8095},callback);
    }catch(error){if(denials.has(error))throw error;return deny();}
  }
  Object.defineProperty(prototype,'connect',{value:connect,writable:false,configurable:false});
  return Object.freeze({blocked:()=>blocked});
}
