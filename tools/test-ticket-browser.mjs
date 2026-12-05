// An explicitly requested local real-browser run. No SDK/server/cloud or existing profile.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { buildTicketBrowserFixture } from '../tests/ticket-browser-fixture.mjs';

const [playwrightModule, browserExecutable, outputDirectory] = process.argv.slice(2);
assert.equal(process.argv.length,5,'Provide installed Playwright module, installed browser and fresh output folder');
assert.ok([playwrightModule,browserExecutable,outputDirectory].every(path.isAbsolute));
assert.ok(!fs.existsSync(outputDirectory),'Preserve prior test evidence');
const {chromium}=await import(pathToFileURL(playwrightModule).href);
const fixture=buildTicketBrowserFixture();
fs.mkdirSync(outputDirectory,{recursive:true});
const htmlPath=path.join(outputDirectory,'pal-ticket-fix-test.html');
fs.writeFileSync(htmlPath,fixture.html,{flag:'wx'});
const report={sourceCommit:execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim(),
  sourcePins:fixture.sourcePins,extractedPageFunctions:fixture.functions,syntheticBackend:true,
  sdkExecuted:false,cloudCalls:0,appDataAccessed:false,checks:[],errors:[],blockedRequests:[],screenshots:[],closed:false};
let context;
try {
  context=await chromium.launchPersistentContext(path.join(outputDirectory,'isolated-browser-profile'),{
    executablePath:browserExecutable,headless:true,offline:true,serviceWorkers:'block',
    viewport:{width:1366,height:900},args:['--disable-background-networking','--disable-sync','--no-first-run']});
  report.browserVersion=context.browser()?.version();
  const localUrl=pathToFileURL(htmlPath).href;
  await context.route('**/*',route=>{
    if (route.request().url()===localUrl) return route.continue();
    report.blockedRequests.push(route.request().url().split('?')[0]);return route.abort();
  });
  const page=context.pages()[0] || await context.newPage();
  page.on('pageerror',error=>report.errors.push(error.message));
  page.on('dialog',dialog=>{report.errors.push('Unexpected browser dialog');dialog.dismiss();});
  await page.goto(localUrl);await page.waitForFunction(()=>window.sampleReady===true);
  const check=async(name,fn)=>{await fn();report.checks.push(name);console.log('PASS '+name);};
  const close=()=>page.evaluate(()=>document.querySelectorAll('.modal-overlay.open').forEach(n=>n.classList.remove('open')));
  const capture=async(name)=>{const file=path.join(outputDirectory,name+'.png');await page.screenshot({path:file,fullPage:false});report.screenshots.push(name+'.png');};
  await check('normal ticket opens and its PNG signatures decode',async()=>{
    await page.locator('#tickets-list-main .ticket-card').first().click();
    assert.equal(await page.locator('#modal-ticket-detail.open').count(),1);
    assert.match(await page.locator('#ticket-detail-grid').innerText(),/SAMPLE-101/);
    await page.waitForFunction(()=>[...document.querySelectorAll('#ticket-detail-grid img')].every(img=>img.complete&&img.naturalWidth>0));
    assert.equal(await page.locator('#ticket-detail-grid img').count(),2);
    await capture('desktop-ticket');await close();
  });
  await check('malicious hidden ID remains inert in both real ticket lists',async()=>{
    for(const view of ['main','project']){
      await page.selectOption('#sample-view',view);
      await page.locator(view==='main'?'#tickets-list-main .ticket-card':'#project-ticket-list .ticket-card').nth(1).click();
      assert.equal(await page.evaluate(()=>sampleFixture.selected().id===sampleFixture.attackId),true);
      assert.equal(await page.evaluate(()=>window.sampleInjected),false);await close();
    }
  });
  await check('Enter and Space activate the selected ticket',async()=>{
    for(const key of ['Enter','Space']){
      const card=page.locator('#project-ticket-list .ticket-card').first();await card.focus();await card.press(key);
      assert.equal(await page.locator('#modal-ticket-detail.open').count(),1);await close();
    }
  });
  await check('stored markup, quantities and signature attributes do not execute',async()=>{
    await page.locator('#project-ticket-list .ticket-card').nth(2).click();
    assert.ok((await page.locator('#ticket-detail-grid').innerText()).includes('<img src=x'));
    assert.equal(await page.locator('#ticket-detail-grid [onerror], #ticket-detail-grid svg, #ticket-detail-grid script').count(),0);
    assert.ok((await page.locator('#ticket-detail-grid').innerText()).includes('Signature image unavailable'));
    await page.locator('#modal-ticket-detail .modal-actions').getByRole('button',{name:'Edit Ticket',exact:true}).click();
    assert.equal(await page.locator('#modal-extra-ticket [onfocus]').count(),0);
    assert.equal(await page.evaluate(()=>window.sampleInjected),false);await close();
  });
  await check('actual editor updates a sample ticket and retains its signatures',async()=>{
    await page.locator('#project-ticket-list .ticket-card').first().click();
    await page.locator('#modal-ticket-detail .modal-actions').getByRole('button',{name:'Edit Ticket',exact:true}).click();
    await page.fill('#ticket-description','Browser-tested sample edit');await page.fill('.tl-rate','30');
    await page.locator('.tl-rate').dispatchEvent('input');
    assert.equal(await page.inputValue('#ticket-grand-total'),'$270.00');
    await page.click('#save-ticket-btn');await page.waitForFunction(()=>window.sampleWrites===1);
    assert.equal(await page.evaluate(()=>sampleFixture.records()[0].description),'Browser-tested sample edit');
    assert.ok((await page.evaluate(()=>sampleFixture.records()[0].contractorSignature)).startsWith('data:image/png;base64,'));
  });
  await check('foreman inputs remain usable and pricing remains locked',async()=>{
    await page.selectOption('#sample-role','field');await page.click('#sample-new');
    assert.equal(await page.locator('.tl-rate').isDisabled(),true);
    assert.equal(await page.locator('.tl-st').isEnabled(),true);
    assert.equal(await page.locator('#ticket-description').isEnabled(),true);await close();
  });
  await check('actual new-ticket save and drawn signature stay within the sample backend',async()=>{
    await page.selectOption('#sample-role','office');await page.click('#sample-new');
    await page.fill('#ticket-number','SAMPLE-104');await page.fill('#ticket-description','New local sample');
    const canvas=page.locator('#ticket-pal-signature');await canvas.scrollIntoViewIfNeeded();
    const box=await canvas.boundingBox();await page.mouse.move(box.x+25,box.y+20);await page.mouse.down();
    await page.mouse.move(box.x+100,box.y+38,{steps:8});await page.mouse.up();
    await page.click('#save-ticket-btn');await page.waitForFunction(()=>window.sampleWrites===2);
    assert.equal(await page.evaluate(()=>sampleFixture.records().at(-1).ticketNo),'SAMPLE-104');
    assert.ok((await page.evaluate(()=>sampleFixture.records().at(-1).palSignature)).startsWith('data:image/png;base64,'));
  });
  await check('search still filters the real main ticket renderer',async()=>{
    await page.selectOption('#sample-view','main');await page.fill('#ticket-search','SAMPLE-104');
    assert.equal(await page.locator('#tickets-list-main .ticket-card').count(),1);await page.fill('#ticket-search','');
  });
  for(const [label,width,height] of [['tablet',820,1180],['phone',390,844]]){
    await check(label+' viewport keeps ticket opening, close and edit controls usable',async()=>{
      await page.setViewportSize({width,height});await page.click('#sample-reset');
      await page.locator('#tickets-list-main .ticket-card').first().click();
      const edit=page.locator('#modal-ticket-detail').getByRole('button',{name:'Edit Ticket',exact:true});
      const mobileEdit=page.locator('#modal-ticket-detail .ticket-mobile-actions').getByRole('button',{name:'Edit Ticket',exact:true});
      const target=await mobileEdit.isVisible()?mobileEdit:edit.last();
      await capture(label+'-ticket');await target.click();
      assert.equal(await page.locator('#ticket-description').isVisible(),true);
      await page.locator('.ticket-modal-close-top').click();
      assert.equal(await page.locator('#modal-extra-ticket.open').count(),0);
    });
  }
  assert.deepEqual(report.errors,[],'Browser JavaScript errors');
  assert.deepEqual(report.blockedRequests,[],'Unexpected external resource request');
  report.result='PASS';
} catch(error) {
  report.result='FAIL';report.failure=String(error.stack||error);process.exitCode=1;console.error(report.failure);
} finally {
  if(context){await context.close();report.closed=true;}
  fs.writeFileSync(path.join(outputDirectory,'browser-results.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({result:report.result,checks:report.checks.length,closed:report.closed,htmlPath}));
}
