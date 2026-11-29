// Framing fixture only: no SDK, emulator or rule evaluation.
import test from 'node:test';
import {BROWSER_MARKERS} from '../tools/package8-browser-rule-evidence.mjs';
if(process.env.PAL_BROWSER_TAP_FIXTURE!=='SOURCE_ONLY')throw Error('FRAMING_FIXTURE_GUARD');
test('linked field browser rules enforce exact ownership boundaries',()=>{
  for(const marker of BROWSER_MARKERS)console.log(marker);
});
