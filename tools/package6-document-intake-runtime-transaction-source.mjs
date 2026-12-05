// Inactive finite intake derivation. Canonical hooks/host remain unchanged.
// Native provenance, backend, retry containment and execution are UNQUALIFIED.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildDocumentFlowWitnessSource} from './package6-document-flow-runtime-witness-source.mjs';
const pins=Object.freeze({
  'tools/package6-document-flow-runtime-transaction-hook-source.mjs':'7cc278ea9a0034926be7499b42b4eff687299ef3e57f66b33611ac0c927f3057',
  'tools/package6-document-flow-runtime-firestore-entry-source.mjs':'be915fc6a0eb9c9c2f9c6f33584a348636ab41366726e32ea934eca2b430b245',
  'tools/package6-document-flow-runtime-firestore-host-source.mjs':'6fdd621c5a08c4097b65e6aced63b45bea0d73822ce99c3224725da7824fcf3e',
  'tools/package6-document-flow-runtime-witness-source.mjs':'bc9b5614cef784f59d974fd2ba3f53df78516f5cb10029b102d80faa95b73535',
  'tools/package6-document-intake-runtime-rollback.mjs':'9a0eac23f2fa973a56758c202928cf10de4d855143c8ab9df96bbcdf08cedc72',
  'functions-public-intake/index.js':'21609f2fae290203538d3bb5d54a7b3020f2129463d6236a2327f463d3016536',
  'tools/package6-public-intake-update-source.mjs':'3dadfc2e6fc68e5554019f269cbb79fd7ec550cf69a3b6d20d30e0a1c8843f8d'
});
const deny=()=>{throw Error('P6_INTAKE_TRANSACTION_SOURCE_DENIED');};
const hash=s=>createHash('sha256').update(s).digest('hex');
const once=(s,a,b)=>{if(s.split(a).length!==2)deny();return s.replace(a,()=>b);};
export function buildDocumentIntakeTransactionSource(read=name=>fs.readFileSync(new URL('../'+name,import.meta.url))){
  const input=Object.fromEntries(Object.entries(pins).map(([name,pin])=>{const b=read(name);if(!Buffer.isBuffer(b)||hash(b)!==pin)deny();return[name,b.toString('utf8').replaceAll('\r\n','\n')];}));
  let hook=input['tools/package6-document-flow-runtime-transaction-hook-source.mjs'];
  hook=once(hook,'snapshotValue,admit,valueContract}) {','snapshotValue,admit,valueContract,acceptDenial,drainRollback}) {');
  hook=once(hook,"let entry=null,callbackResult,resultSeen=false;","let entry=null,callbackResult,resultSeen=false,denialError=null;\n  if(typeof acceptDenial!=='function'||types.isProxy(acceptDenial)||typeof drainRollback!=='function'||types.isProxy(drainRollback))throw deny();");
  hook=once(hook,"    async rollback(){\n",`    async rollback(){
      if(phase==='DENIAL_PENDING'){
        if(this!==transaction||busy||writes.length||commitCalls||nativeCommitCalls||++rollbackCalls!==1)return fail('DENIAL_ROLLBACK_ORDER');
        phase='DENIAL_ROLLBACK';busy=true;
        try{await drainRollback(transaction,original.rollback);valuesHealthy();phase='DENIED';}
        catch{unsafe=true;phase='FAILED';primary??='DENIAL_ROLLBACK';closure.push('DENIAL_ROLLBACK_UNSETTLED');}
        finally{busy=false;}return undefined;
      }
`);
  hook=once(hook,"      },error=>{unsafe=true;phase='FAILED';primary??='CALLBACK';throw error;}]);",`      },error=>{
        let accepted=false;
        try{valuesHealthy();if(phase==='CALLBACK'&&!busy&&!writes.length&&!commitCalls&&!nativeCommitCalls)
          accepted=acceptDenial(error,transaction)===true;valuesHealthy();}
        catch{unsafe=true;}
        if(accepted&&!unsafe){denialError=error;phase='DENIAL_PENDING';throw error;}
        unsafe=true;phase='FAILED';primary??='CALLBACK';throw error;
      }]);`);
  hook=once(hook,'  return Object.freeze({\n    capture,settle,',`  function settleDenial(error){
    if(phase!=='DENIED'||error!==denialError)return false;
    valuesHealthy();if(callbackCalls!==1||rollbackCalls!==1||writes.length||commitCalls||nativeCommitCalls||busy)return fail('DENIAL_SETTLEMENT');
    phase='DENIED_DONE';return true;
  }
  return Object.freeze({
    capture,settle,settleDenial,`);
  hook=once(hook,"      }catch(error){unsafe=true;primary??='CALLBACK';throw error;}\n    },", "      }catch(error){let accepted=false;try{accepted=settleDenial(error);}catch{unsafe=true;primary??='DENIAL_SETTLEMENT';}if(accepted)throw error;unsafe=true;primary??='CALLBACK';throw error;}\n    },");
  hook=once(hook,"!['READY','DONE'].includes(phase)","!['READY','DONE','DENIED_DONE'].includes(phase)");
  let entry=input['tools/package6-document-flow-runtime-firestore-entry-source.mjs'];
  entry=once(entry,'let active=null,unsafe=false,','let lastHookState=null;\n  let active=null,unsafe=false,');
  entry=once(entry,'const state=op.hook.diagnostic();','const state=op.hook.diagnostic();lastHookState=state;');
  entry=once(entry,'active:active!==null,unsafe:', 'lastHookState,active:active!==null,unsafe:');
  entry=once(entry,"'./package6-document-flow-runtime-transaction-hook-source.mjs'","'./package6-document-intake-runtime-transaction-hook.generated.mjs'");
  entry=once(entry,"['methods','binding','resolveReference','snapshotValue','admit','valueContract']","['methods','binding','resolveReference','snapshotValue','admit','valueContract','acceptDenial','drainRollback']");
  entry=once(entry,"    }catch(error){poison('TRANSACTION');throw error;}",`    }catch(error){
      let accepted=false;try{accepted=op?.hook?.settleDenial(error)===true;}catch{poison('DENIAL_SETTLEMENT');}
      if(accepted){try{closeHook(op);safe();unchanged();completed++;}catch{poison('DENIAL_CLOSE');}throw error;}
      poison('TRANSACTION');throw error;
    }`);
  let host=input['tools/package6-document-flow-runtime-firestore-host-source.mjs'];
  host=once(host,"'./package6-document-flow-runtime-firestore-entry-source.mjs'","'./package6-document-intake-runtime-firestore-entry.generated.mjs'");
  host=once(host,"'./package6-document-flow-runtime-transaction-hook-source.mjs'","'./package6-document-intake-runtime-transaction-hook.generated.mjs'");
  host="import {createDocumentIntakeRollbackDrain} from './package6-document-intake-runtime-rollback.mjs';\n"+host;
  host=once(host,'prepareDocumentFlowFirestoreHost({db,modules,qualificationMaxAttempts})','prepareDocumentIntakeFirestoreHost({db,modules,qualificationMaxAttempts,HttpsError})');
  host=once(host,'  const classes={};','  const classes={};let errorPrototype;');
  host=once(host,'    const names=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS);',`    if(typeof HttpsError!=='function'||types.isProxy(HttpsError))fail('ERROR_CLASS');
    errorPrototype=own(HttpsError,'prototype');chain(HttpsError);chain(errorPrototype);
    const names=Object.keys(DOCUMENT_FIRESTORE_HOST_SOURCE_PINS);`);
  host=once(host,"if(phase!=='INSTALLED'||busy||transactions.has(actualTx))","if(phase!=='INSTALLED'||busy||transactions.has(actualTx)||claimed>=3)");
  host=once(host,'transactions.add(actualTx);observed.claimed=true;claimed++;',`transactions.add(actualTx);observed.claimed=true;claimed++;
    const ordinal=claimed;
    const messages={2:'This PAL link is invalid.',3:'This PAL packet is complete or closed.'};
    const acceptDenial=(error,tx)=>{
      invariant();if(tx!==actualTx||!messages[ordinal]||!error||types.isProxy(error)||Object.getPrototypeOf(error)!==errorPrototype)return false;
      return own(error,'code')==='permission-denied'&&own(error,'message')===messages[ordinal];
    };
    const drainRollback=async(tx,rollback)=>{
      invariant();if(tx!==actualTx||rollback!==methods.rollback||!messages[ordinal])fail('DENIAL_ROLLBACK_SCOPE');
      const drain=createDocumentIntakeRollbackDrain({db,transaction:actualTx,rollback});
      let primary;
      try{await drain.run();invariant();}catch(error){primary=error;}
      finally{try{drain.close();}catch(error){closure.push('INTAKE_ROLLBACK_CLOSE');primary??=error;}}
      const state=drain.diagnostic();if(primary||state.unsafe||!state.sent||!state.settled||!state.observerReleased||!state.closed)fail('INTAKE_ROLLBACK_UNSETTLED');
    };`);
  host=once(host,'return Object.freeze({methods,binding:guardedBinding,valueContract,resolveReference:',
    'return Object.freeze({methods,binding:guardedBinding,valueContract,acceptDenial,drainRollback,resolveReference:');
  let witness=buildDocumentFlowWitnessSource().source.replaceAll('\r\n','\n');
  witness="import {createDocumentIntakeRollbackWitnessPort} from './package6-document-intake-runtime-rollback.mjs';\n"+witness;
  witness=once(witness,'const original=db.request;let active=', 'const original=db.request;const rollbackPort=createDocumentIntakeRollbackWitnessPort(db,original);let active=');
  witness=once(witness,'const safe=condition=>{if(!condition)', 'const safe=condition=>{rollbackPort.assertHealthy();if(!condition)');
  witness=once(witness,"if(args[0]!=='commit'){safe(!unsafe&&this===db);return Reflect.apply(original,this,args);}",
    "if(args[0]!=='commit'){safe(!unsafe&&this===db);if(args[0]==='rollback')return rollbackPort.request(this,args);return Reflect.apply(original,this,args);}");
  witness=once(witness,'  }});\n  return Object.freeze({','  }});\n  rollbackPort.seal();\n  return Object.freeze({');
  witness=once(witness,'...diagnostic,unsafe,executionReady:false','...diagnostic,unsafe:unsafe||rollbackPort.diagnostic().unsafe,executionReady:false');
  const files={hook,entry,host,witness};for(const source of Object.values(files))new vm.Script(source.replace(/^import .*;\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({hookSource:hook,entrySource:entry,hostSource:host,witnessSource:witness,manifest:Object.freeze({inputs:pins,
    hashes:Object.freeze(Object.fromEntries(Object.entries(files).map(([k,v])=>[k,hash(v)]))),
    transactionCount:3,allowedDenials:Object.freeze(['wrong-token-update','closed-update']),
    executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['EXACT_EIGHT_CASE_BRIDGE_AND_NATIVE_ERROR_EXPORT_ASSOCIATION','NATIVE_READ_REQUEST_PROVENANCE_AND_RETRY_CONTAINMENT',
      'ISOLATED_BACKEND_DURABLE_JOURNAL_AND_OWNED_SUPERVISOR_SHUTDOWN'])})});
}
