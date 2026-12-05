// Reuse current saved-page setup only, not its passing test suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
const parent=new URL('./sensitive-approval-recovery-page.test.mjs',import.meta.url);
const text=fs.readFileSync(parent,'utf8'),cut=text.indexOf("test('saved page keeps recovery");assert.ok(cut>0);
const prefix=text.slice(0,cut).replaceAll('import.meta.url',JSON.stringify(parent.href))
  .replace(/from '([^']+)'/g,(all,spec)=>spec.startsWith('.')?`from '${new URL(spec,parent).href}'`:all);
const {setup}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {setup};').toString('base64'));

test('same-UID Firebase User replacement invalidates acknowledged receipt before recovery dispatch',async()=>{
  const x=await setup(),before=x.calls.length;
  x.app.browser.auth.currentUser={...x.app.browser.auth.currentUser};
  await x.recover();assert.equal(x.calls.length,before,'old account-object receipt must not dispatch inspection in replacement session');
});
test('same-UID Firebase User replacement invalidates delayed approval observation',async()=>{
  const x=await setup(),held=x.holdReply('inspectSensitiveDownloadApprovalV1'),pending=x.recover();await held.ready;
  x.app.browser.auth.currentUser={...x.app.browser.auth.currentUser};
  const target=x.app.browser.document.getElementById('sensitive-document-journey-status'),before=target.textContent;
  held.release();assert.equal(await pending,undefined,'old session observation must not settle');assert.equal(target.textContent,before);
});

for(const delayed of [false,true])test(`page account replacement invalidates ${delayed?'delayed observation':'receipt before dispatch'}`,async()=>{
  const x=await setup();let held,pending;
  if(delayed){held=x.holdReply('inspectSensitiveDownloadApprovalV1');pending=x.recover();await held.ready;}
  x.app.browser.currentUser={...x.app.browser.currentUser};
  const count=x.calls.length,target=x.app.browser.document.getElementById('sensitive-document-journey-status'),before=target.textContent;
  if(delayed){held.release();assert.equal(await pending,undefined);}else await x.recover();
  assert.equal(x.calls.length,count);if(delayed)assert.equal(target.textContent,before);else assert.match(target.textContent,/No current acknowledged approval ID/);
});
