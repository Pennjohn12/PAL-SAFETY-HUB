// Native execution ONLY under the separately approved bounded supervisor.
import test from 'node:test';
import {importSameVersionSdk,requireSameVersionRulesScope} from '../../tools/package6-client-server-rules-sdk.mjs';
import {runSameVersionRulesMatrix} from '../../tools/package6-client-server-rules-matrix-r08.mjs';
import {installSameVersionNetworkGuard} from '../../tools/package6-client-server-rules-network-r07.mjs';
requireSameVersionRulesScope(process.env);
test('same-version synthetic private rules and actual saved-page ordinary helpers',{timeout:120000},async()=>{
  const guard=installSameVersionNetworkGuard();
  try{await runSameVersionRulesMatrix({env:process.env,loadSdk:()=>importSameVersionSdk({env:process.env}),emit:line=>console.log(line)});
    if(guard.blocked()!==0)throw Error('P6_LOCAL_NETWORK_ATTEMPT_BLOCKED');}
  finally{guard.close();}
});
