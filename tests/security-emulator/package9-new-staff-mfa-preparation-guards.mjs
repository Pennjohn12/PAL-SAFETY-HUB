// Local demo orchestration only. A timeout leaves a started operation uncertain;
// callers must not clean its fixture until every operation is known to settle.
export function bounded(signal,ms=5000){return new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{
    const error=Error('Bounded demo barrier timeout');error.uncertain=true;reject(error);
  },ms);
  Promise.resolve(signal).then(value=>{clearTimeout(timer);resolve(value);},
    error=>{clearTimeout(timer);reject(error);});
});}

export async function settleStarted(operations,ms=20000){
  // allSettled drains every started operation even if the first one rejects.
  const settled=await bounded(Promise.allSettled(operations),ms);
  const failure=settled.find(result=>result.status==='rejected');
  if(failure)throw failure.reason;
  return settled.map(result=>result.value);
}

export function observeStarted(operation){
  // Attach both handlers at creation time; delayed barrier work cannot leave an
  // unhandled rejection before the test awaits its result.
  return Promise.resolve(operation).then(value=>({status:'fulfilled',value}),
    reason=>({status:'rejected',reason}));
}

export function createPreReadGate(){
  let entered,release;
  const enteredPromise=new Promise(resolve=>{entered=resolve;});
  const releasedPromise=new Promise(resolve=>{release=resolve;});
  let first=true;
  return Object.freeze({
    entered:enteredPromise,
    release:()=>release(),
    beforeRead:async()=>{
      if(first){first=false;entered();await releasedPromise;}
    }
  });
}
