import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {buildLoopbackDomSource} from '../tools/package8-loopback-dom-source.mjs';
test('visible evidence publisher uses fixed fields without native bootstrap or timers',()=>{
  const {html}=buildLoopbackDomSource();assert.ok(html.includes('<pre id="evidence">P8_EVIDENCE_UNRUN</pre>'));
  const start=html.indexOf('g.publish=()=>'),end=html.indexOf('\nconst fail=',start);
  assert.ok(start>0&&end>start);
  const g={stages:['ONE'],failed:false,finished:true,networkAttempts:0,violations:0};
  const result={dataset:{status:'PASS'},textContent:'fixed'},evidence={textContent:''};
  vm.runInNewContext(html.slice(start,end),{g,document:{getElementById:id=>id==='result'?result:evidence}});
  g.publish();assert.deepEqual(JSON.parse(evidence.textContent),{status:'PASS',text:'fixed',stages:['ONE'],failed:false,finished:true,networkAttempts:0,violations:0});
  g.failed=true;g.networkAttempts=1;g.publish();assert.equal(JSON.parse(evidence.textContent).failed,true);
  assert.equal(JSON.parse(evidence.textContent).networkAttempts,1);
  assert.match(html,/finally \{globalThis\.__palNativeGuard\.publish\(\);\}/);
});
