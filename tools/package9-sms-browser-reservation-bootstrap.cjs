'use strict';
const fs=require('node:fs');
const path=require('node:path');
try {
  const target=process.env.PAL_P9_BROWSER_RESERVATION_DIAG_FILE;
  if(typeof target!=='string'||!path.isAbsolute(target)) throw new Error('BOOTSTRAP_INVALID');
  const resolved=path.resolve(target),stat=fs.lstatSync(resolved);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>4096) throw new Error('BOOTSTRAP_INVALID');
  fs.appendFileSync(resolved,'P9_BROWSER_RESERVATION_DIAG=PROCESS_BOOTSTRAP_ENTERED\n',{encoding:'utf8',flag:'a'});
} catch { throw new Error('BOOTSTRAP_INVALID'); }
