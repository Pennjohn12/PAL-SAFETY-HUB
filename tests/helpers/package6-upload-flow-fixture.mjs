// Reuse exact reviewed six-file closure with injected ports only. No external
// dependency resolution, SDK initialization, native request or data operation.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import path from 'node:path';
import {buildUploadScanQueueSource} from '../../tools/package6-upload-scan-queue-source.mjs';
import {inspectUploadRecoveryFactoryClosure} from '../../tools/package6-upload-recovery-closure.mjs';
export function loadUploadFlowFixtureSource(){
  const checked=inspectUploadRecoveryFactoryClosure(buildUploadScanQueueSource()),cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    assert.ok(Object.hasOwn(checked.files,name));const module={exports:{}};cache.set(name,module);
    new Function('require','module','exports',checked.files[name])(spec=>{
      if(spec==='node:crypto'||spec==='crypto')return crypto;
      assert.ok(typeof spec==='string'&&spec.startsWith('./')&&!/[\\:\r\n\0]/.test(spec));
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);
    return module.exports;
  }
  return load(checked.manifest.entry);
}
