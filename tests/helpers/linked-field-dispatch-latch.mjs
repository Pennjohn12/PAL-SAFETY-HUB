// Explicit synthetic-provider entry latch; no sleeps or SDK/browser activity.
export function dispatchLatch(){
  let count=0;const waits=new Set();
  return {signal(){count++;for(const waiter of [...waits])if(count>=waiter.target){waits.delete(waiter);clearTimeout(waiter.timer);waiter.resolve();}},
    wait(target=1){
      if(count>=target)return Promise.resolve();
      return new Promise((resolve,reject)=>{
        const waiter={target,resolve,timer:null};
        waiter.timer=setTimeout(()=>{waits.delete(waiter);reject(Error('SYNTHETIC_DISPATCH_NOT_REACHED'));},2000);
        waits.add(waiter);
      });
    }};
}
