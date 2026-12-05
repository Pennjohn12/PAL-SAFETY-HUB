import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const {classifySmsSendFailure} = require('../functions/sms-send-outcome-policy.js');
const source = fs.readFileSync(new URL('../functions/index.js', import.meta.url), 'utf8');

test('pre-dispatch errors and explicit provider rejection are the only refund-safe outcomes', () => {
  assert.equal(classifySmsSendFailure({dispatchStarted: false, definitiveProviderRejection: false, acceptedProviderResponse: false}), 'safe-failure');
  assert.equal(classifySmsSendFailure({dispatchStarted: true, definitiveProviderRejection: true, acceptedProviderResponse: false}), 'safe-failure');
  assert.equal(classifySmsSendFailure({dispatchStarted: true, definitiveProviderRejection: false, acceptedProviderResponse: false}), 'ambiguous');
  assert.equal(classifySmsSendFailure({dispatchStarted: true, definitiveProviderRejection: true, acceptedProviderResponse: true}), 'accepted');
});

test('malformed state flags fail closed', () => {
  assert.throws(() => classifySmsSendFailure({dispatchStarted: 'yes', definitiveProviderRejection: false, acceptedProviderResponse: false}), /SMS_SEND_OUTCOME_INPUT_INVALID/);
  assert.throws(() => classifySmsSendFailure({dispatchStarted: false, definitiveProviderRejection: false}), /SMS_SEND_OUTCOME_INPUT_INVALID/);
});

test('sender distinguishes ambiguous provider outcomes from proven rejection before refund', () => {
  const sender = source.slice(source.indexOf('exports.sendAppText'), source.indexOf('exports.getMyEmployeeCenter'));
  assert.match(sender, /classifySmsSendFailure\(/);
  assert.match(sender, /status: 'unknown'/);
  assert.match(sender, /if \(outcome === 'ambiguous'\)/);
  assert.match(sender, /if \(outcome === 'accepted'\)/);
  assert.match(sender, /callbackEvidence\.observed/);
  assert.match(sender, /failureMessage: 'Text send was rejected before provider acceptance\.'/);
  assert.doesNotMatch(sender, /failureMessage: cleanText\(error\?\.message/);
  assert.match(sender, /releaseSmsMessage\(usage\.usageId\)/);
  assert.ok(sender.indexOf("if (outcome === 'safe-failure')") < sender.indexOf('releaseSmsMessage(usage.usageId)'));
});
