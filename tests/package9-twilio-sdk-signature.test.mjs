import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);
const twilio = require('../functions/node_modules/twilio');

const authToken = 'synthetic-pal-auth-token-only-for-local-tests';
const callbackUrl = 'https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus?logId=qa-log-01&token=' + 'b'.repeat(64);
const form = Object.freeze({
  AccountSid: 'AC11111111111111111111111111111111',
  MessageSid: 'SM22222222222222222222222222222222',
  MessageStatus: 'sent',
  FutureTwilioParameter: 'retained'
});

function syntheticSignature(url, params) {
  const data = url + Object.keys(params).sort().map(key => key + params[key]).join('');
  return crypto.createHmac('sha1', authToken).update(data).digest('base64');
}

test('installed Twilio SDK accepts a synthetic signature only for the exact URL and complete form map', () => {
  const signature = syntheticSignature(callbackUrl, form);
  assert.equal(twilio.validateRequest(authToken, signature, callbackUrl, form), true);
  assert.equal(twilio.validateRequest(authToken, signature, callbackUrl + '&extra=1', form), false);
  assert.equal(twilio.validateRequest(authToken, signature, callbackUrl, {...form, MessageStatus: 'failed'}), false);
  assert.equal(twilio.validateRequest(authToken, signature, callbackUrl, {...form, AddedByTest: 'not-signed'}), false);
  assert.equal(twilio.validateRequest(authToken, 'invalid-signature', callbackUrl, form), false);
});
