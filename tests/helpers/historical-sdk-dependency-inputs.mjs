// Read-only historical evidence for consumed preparation contracts. Never a
// production fallback: current builders must still reject current-source drift.
import fs from 'node:fs';
const baseline='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-restore-r02/source/';
const manager='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-read-sdk14-r05/payload/tools/pnpm/';
export function historicalSdkRead(name){
  return fs.readFileSync(name.startsWith('functions-employee-link/')&&['package.json','pnpm-lock.yaml','pnpm-workspace.yaml'].includes(name.slice(24))
    ?baseline+name.slice(24):name.startsWith('@manager/')?manager+name.slice(9):name);
}
