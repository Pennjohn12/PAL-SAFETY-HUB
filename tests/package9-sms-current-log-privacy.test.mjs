import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');

test('current SMS sender persists only the destination last four in its delivery row',()=>{
  const start=source.indexOf('exports.sendAppText = onCall(');
  const end=source.indexOf("exports.updateTextDeliveryStatus = onRequest(",start);
  assert.ok(start>=0&&end>start,'expected the current SMS callable and following callback export');
  const sender=source.slice(start,end);
  const logWrite=sender.match(/await smsLogRef\.set\(\{([\s\S]*?)\n\s*\}\);/);
  assert.ok(logWrite,'expected a durable SMS delivery row');
  assert.match(logWrite[1],/destinationLast4:\s*to\.slice\(-4\)/);
  assert.doesNotMatch(logWrite[1],/(^|[,\n\s])to\s*[,}:]/);
  assert.doesNotMatch(logWrite[1],/messageBody|\bbody\b|intakeUrl/);
});

test('integration health exposes only the last-four field and does not fall back to stored phone',()=>{
  const start=source.indexOf('async function getIntegrationHealthData()');
  const end=source.indexOf('\nexports.',start);
  assert.ok(start>=0&&end>start,'expected integration-health mapper');
  const mapper=source.slice(start,end);
  assert.match(mapper,/destinationLast4:\s*cleanText\(row\.destinationLast4,\s*4\)/);
  assert.doesNotMatch(mapper,/row\.to|replace\(\/\\D/);
});
