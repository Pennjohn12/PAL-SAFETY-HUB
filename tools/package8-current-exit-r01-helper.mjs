// Pure lifecycle bridge. Caller must finish SDK/backend closure and synchronous
// evidence first. This does not establish that those earlier operations passed.
export const SUCCESS_MARKER='P8_CURRENT_RECOVERY_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP\n';
export function flushSuccessfulCompletion({write,exit,schedule,cancel},marker=SUCCESS_MARKER){
  if(![write,exit,schedule,cancel].every(f=>typeof f==='function')||marker!==SUCCESS_MARKER)throw Error('P8_EXIT_ARGUMENTS');
  let settled=false,timer;
  const finish=code=>{if(settled)return;settled=true;if(timer!==undefined)cancel(timer);exit(code);};
  timer=schedule(()=>finish(1),2000);
  try{write(marker,error=>finish(error?1:0));}catch{finish(1);}
}
