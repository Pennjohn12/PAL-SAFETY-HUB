// INACTIVE fixture assembly only. Reuses the previously reviewed ownership
// ledger/lifecycle rather than replacing commit observation or process control.
// No SDK import/init, process, socket, certificate generation or file IO here.
import {isDeepStrictEqual} from 'node:util';
import {createPayrollRuntimeLedger,runPayrollRuntimeLifecycle} from '../tests/security-emulator/package6-payroll-runtime-fixture.mjs';
import {payrollReviewRuntimeQualificationFixture,requirePayrollReviewRuntimeQualificationScope,preparePayrollReviewRuntimeQualification} from './package6-payroll-review-runtime-qualification.mjs';
const deny=()=>{throw Error('P6_REVIEW_OWNED_RUNTIME_DENIED');};
export function createPayrollReviewQualificationJournal(fixture,{create,append}){
  if(!isDeepStrictEqual(fixture,payrollReviewRuntimeQualificationFixture(fixture?.owner))||typeof create!=='function'||typeof append!=='function')return deny();
  // Future host must supply durable create-new/fsync ports. Returning from a
  // mock port proves neither persistence nor record ownership.
  if(create(JSON.stringify({version:1,project:fixture.project,owner:fixture.owner,paths:fixture.fixedPaths,maxAuditPaths:2})+'\n')!==true)return deny();
  const allocated=new Set();
  return path=>{
    if(typeof path!=='string'||/[\r\n]/.test(path)||!/^sensitiveVaultAuditEvents\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(path)||allocated.has(path)||allocated.size>=2)return deny();
    if(append(JSON.stringify({version:1,path})+'\n')!==true)return deny();allocated.add(path);
  };
}
export function preparePayrollReviewOwnedRuntime({env,fixture,db,witness,ledgerPorts,journal,runtimeOptions}){
  requirePayrollReviewRuntimeQualificationScope(env);
  if(!isDeepStrictEqual(fixture,payrollReviewRuntimeQualificationFixture(fixture?.owner))||db?.projectId!==fixture.project||runtimeOptions?.app?.options?.projectId!==fixture.project||typeof runtimeOptions.getFirestore!=='function')return deny();
  if(['doc','getAll','batch','runTransaction'].some(k=>typeof db[k]!=='function'))return deny();
  if(!ledgerPorts||['isServerTimestamp','isIncrement','isTimestamp','readTimestamp'].some(k=>typeof ledgerPorts[k]!=='function')||!Number.isSafeInteger(ledgerPorts.earliestMillis))return deny();
  const admit=createPayrollReviewQualificationJournal(fixture,journal);
  const ledger=createPayrollRuntimeLedger({fixture:{owner:fixture.owner,seed:fixture.seeds,fixedPaths:fixture.fixedPaths,maxAuditPaths:2},db,witness,
    isServerTimestamp:ledgerPorts.isServerTimestamp,isIncrement:ledgerPorts.isIncrement,isTimestamp:ledgerPorts.isTimestamp,readTimestamp:ledgerPorts.readTimestamp,
    earliestMillis:ledgerPorts.earliestMillis,onAdmitPath:admit});
  const qualification=preparePayrollReviewRuntimeQualification({...runtimeOptions,env,users:fixture.users,now:()=>fixture.nowSeconds,
    getFirestore:app=>{if(app!==runtimeOptions.app||runtimeOptions.getFirestore(app)!==db)return deny();return db;},wrapStore:native=>{if(native!==db)return deny();return ledger.capture;}});
  let consumed=false;
  return Object.freeze({executionReady:false,async run({exercise,terminate,deleteApp}){
    if(consumed||[exercise,terminate,deleteApp].some(v=>typeof v!=='function'))return deny();consumed=true;
    let began=false;
    // All writes, including fixture seeds, pass through the existing witness +
    // content/timestamp/version binder. Unknown witness closure blocks cleanup.
    return runPayrollRuntimeLifecycle({run:async()=>{began=true;await ledger.seed();await exercise(qualification,fixture.request);await ledger.validate();},
      cleanup:async()=>{if(began)await ledger.cleanup();},terminate,deleteApp,
      diagnostic:ledger.diagnostic,nativeDiagnostic:ledger.nativeDiagnostic,observerDiagnostic:ledger.observerDiagnostic,witnessDiagnostic:ledger.witnessDiagnostic});
  }});
}
