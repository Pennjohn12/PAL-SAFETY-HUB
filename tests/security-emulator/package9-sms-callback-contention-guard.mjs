import {settleStarted} from './package9-new-staff-mfa-preparation-guards.mjs';

export function createStartGate(){
  let releaseInternal,released=false;
  const wait=new Promise(resolve=>{releaseInternal=resolve;});
  return Object.freeze({
    wait,
    release(){if(!released){released=true;releaseInternal();}},
    get released(){return released;}
  });
}

export function createStartedTracker(){
  const active=new Set();
  return Object.freeze({
    track(operation){
      let observed;
      observed=Promise.resolve(operation).then(value=>{active.delete(observed);return value;},
        error=>{active.delete(observed);throw error;});
      active.add(observed);return observed;
    },
    async drain(ms=20000){if(active.size)await settleStarted([...active],ms);},
    get activeCount(){return active.size;}
  });
}
