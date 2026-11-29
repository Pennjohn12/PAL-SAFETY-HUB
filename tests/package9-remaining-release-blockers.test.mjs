import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=new URL('../',import.meta.url);
const repo=fileURLToPath(root);
const text=name=>fs.readFileSync(new URL(name,root),'utf8');
const main=text('functions/index.js');
const intake=text('functions-public-intake/index.js');
const report=text('PAL_CONTROL/PACKAGE_9_REMAINING_RELEASE_BLOCKERS.md');

test('public SMS callback now verifies Twilio signatures while send reconciliation remains unwired',()=>{
  const block=main.slice(main.indexOf('exports.updateTextDeliveryStatus'),main.indexOf('exports.generateSafetyDraft'));
  const policy=text('functions/sms-delivery-callback-policy.js');
  const handler=text('functions/sms-delivery-callback-handler.js');
  const adapter=text('functions/sms-delivery-callback-transaction-adapter.js');
  assert.match(main,/statusCallback\.searchParams\.set\('token', callbackToken\)/);
  assert.match(block,/invoker: 'public'/);
  assert.match(main,/const twilio = require\('twilio'\)/);
  assert.match(main,/defineSecret\('TWILIO_AUTH_TOKEN'\)/);
  assert.match(block,/secrets: \[twilioAccountSid, twilioAuthToken\]/);
  assert.match(block,/parseCallbackInput\(/);
  assert.match(block,/request\.get\('X-Twilio-Signature'\)/);
  assert.match(block,/twilio\.validateRequest\(/);
  assert.match(block,/tokenMatches\(/);
  assert.match(main,/providerAccountSid: twilioAccountSid\.value\(\)/);
  assert.match(block,/providerAccountSid !== callback\.accountSid/);
  assert.doesNotMatch(block,/request\.get\('host'\)|x-forwarded-host/i);
  assert.doesNotMatch(main,/sms-delivery-callback-handler/);
  assert.match(policy,/expectedAccountSid/);
  assert.match(policy,/providerAccountSid/);
  assert.match(policy,/providerId/);
  assert.match(handler,/X-Twilio-Signature/);
  assert.match(handler,/validateProviderSignature/);
  assert.match(adapter,/collection\('integrationSmsLogs'\)/);
  assert.match(adapter,/runTransaction/);
  assert.match(report,/Account Auth Token secret/);
});

test('SMS reservation emulator evidence is credited while Package 9 remains gated',()=>{
  assert.match(report,/Package 9 is \*\*incomplete and not release-ready\*\*/);
  assert.match(report,/guarded SMS reservation Firestore-only emulator matrix has completed once/);
  assert.match(report,/P0 — remaining task/);
  assert.doesNotMatch(report,/finish the guarded SMS reservation emulator evidence/);
});

test('legacy employee and project authority bridges remain explicit blockers',()=>{
  const center=main.slice(main.indexOf('exports.getMyEmployeeCenter'),main.indexOf('exports.submitEmployeeFieldForm'));
  const submit=main.slice(main.indexOf('exports.submitEmployeeFieldForm'),main.indexOf('exports.updateTextDeliveryStatus'));
  assert.match(center,/employees'\)\.where\('email'/);
  assert.match(center,/projects'\)\.where\('memberEmails'/);
  assert.match(center,/newHireIntakes'\)\.where\('email'/);
  assert.match(submit,/projects'\)\.where\('jobNumber'/);
  assert.match(submit,/projects'\)\.limit\(200\)/);
  assert.doesNotMatch(submit,/memberUids[\s\S]*request\.auth\.uid/);
  assert.match(report,/linked UID\/employee authority and exact UID project membership/);
});

test('background Admin SDK paths are separated by current safety posture',()=>{
  const weekly=main.slice(main.indexOf('exports.sendWeeklyCertWatch'),main.indexOf('exports.monitorIntegrationHealth'));
  const health=main.slice(main.indexOf('exports.monitorIntegrationHealth'),main.indexOf('function dailyFormTemplates'));
  const cleanup=intake.slice(intake.indexOf('exports.cleanupExpiredPublicIntakeUploadsV2'),intake.indexOf('exports.enforceSensitiveVaultRetentionV1'));
  assert.match(weekly,/db\.collection\('employees'\)\.get\(\)/);
  assert.doesNotMatch(weekly,/serviceAccount:/);
  assert.doesNotMatch(health,/serviceAccount:/);
  assert.match(cleanup,/cleanupExpiredUploads/);
  assert.doesNotMatch(cleanup,/serviceAccount:|MODE\.value\(\)/);
  assert.match(intake,/PAL_INITIAL_SCAN_RETRY_MODE', \{ default: 'disabled' \}/);
  assert.match(intake,/PAL_SENSITIVE_VAULT_RETENTION_MODE', \{ default: 'disabled' \}/);
});

test('historical literal hash drift is inventoried without changing old provenance pins',()=>{
  const files=[];
  const walk=directory=>{for(const entry of fs.readdirSync(directory,{withFileTypes:true})){
    const candidate=path.join(directory,entry.name);
    if(entry.isDirectory()&&entry.name!=='node_modules')walk(candidate);
    else if(entry.isFile()&&entry.name.endsWith('.test.mjs'))files.push(candidate);
  }};
  walk(path.join(repo,'tests'));
  const mismatches=[];
  const pattern=/["']([^"']+\.(?:js|mjs|json|rules|html|ps1|sh))["']\s*:\s*["']([0-9a-f]{64})["']/g;
  for(const file of files)for(const match of fs.readFileSync(file,'utf8').matchAll(pattern)){
    const candidate=path.resolve(repo,match[1].replaceAll('\\','/'));
    if(!fs.existsSync(candidate))continue;
    const actual=crypto.createHash('sha256').update(fs.readFileSync(candidate)).digest('hex');
    if(actual!==match[2])mismatches.push(`${path.basename(file)}:${match[1]}`);
  }
  assert.equal(mismatches.length,11);
  assert.equal(new Set(mismatches.map(value=>value.split(':')[0])).size,8);
  assert.match(report,/711\/724/);
  assert.match(report,/11 mismatched path\/hash entries across 8 historical boundary files/);
});
