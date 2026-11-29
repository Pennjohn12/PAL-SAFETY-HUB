import {bounded,observeStarted} from './package9-new-staff-mfa-preparation-guards.mjs';

// Test-fixture orchestration only. Setup registers its ownership boundary before
// its first write. Every started operation is observed and drained before any
// owned cleanup is allowed.
export async function runOwnedFinalizationFixture({setup,body,drainMs=20000}){
  if(typeof setup!=='function'||typeof body!=='function'
    ||!Number.isSafeInteger(drainMs)||drainMs<1)throw Error('Q fixture lifecycle denied.');
  let current=null,setupComplete=false,uncertain=false,drainFailure=null;
  const operations=[];
  const register=value=>{
    if(current!==null||!value?.safety||typeof value.safety.cleanup!=='function')
      throw Error('Q fixture registration denied.');
    current=value;
  };
  const track=operation=>{
    const started=Promise.resolve(operation);
    operations.push(observeStarted(started));
    return started;
  };
  try{
    const ready=await setup(register);
    if(current===null||ready!==current)throw Error('Q fixture setup binding denied.');
    setupComplete=true;
    return await body(current,track);
  }catch(error){
    if(!setupComplete||error?.uncertain===true)uncertain=true;
    throw error;
  }finally{
    try{await bounded(Promise.all(operations),drainMs);}
    catch(error){uncertain=true;drainFailure=error;}
    try{
      if(current!==null&&setupComplete&&!uncertain)await current.safety.cleanup();
    }finally{
      if(drainFailure)throw drainFailure;
    }
  }
}
