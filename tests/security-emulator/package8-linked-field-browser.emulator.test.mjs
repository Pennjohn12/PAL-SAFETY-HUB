// One guarded browser-rules test. Separate execution approval is required.
import test from 'node:test';
import {runBrowserOwnershipMatrix,requireBrowserDemoScope} from './package8-linked-field-browser-matrix.mjs';
import {guardedBrowserSdkImport,verifyRetainedCandidate} from '../../tools/package8-browser-sdk-smoke.mjs';
requireBrowserDemoScope(process.env);
if(process.env.PAL_APPROVED_BROWSER_MATRIX!=='CONTROL_ROOM_ONE_RUN')throw Error('P8_FIELD_BROWSER_APPROVAL_REQUIRED');
test('linked field browser rules enforce exact ownership boundaries',{timeout:90000},async()=>{
  await runBrowserOwnershipMatrix({
    loadSdk:()=>guardedBrowserSdkImport({env:process.env,verify:verifyRetainedCandidate,importer:url=>import(url)}),
    emit:marker=>console.log(marker)
  });
});
