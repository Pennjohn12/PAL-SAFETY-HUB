'use strict';

function classifySmsSendFailure({dispatchStarted, definitiveProviderRejection, acceptedProviderResponse}) {
  if (typeof dispatchStarted !== 'boolean' || typeof definitiveProviderRejection !== 'boolean'
      || typeof acceptedProviderResponse !== 'boolean') {
    throw new TypeError('SMS_SEND_OUTCOME_INPUT_INVALID');
  }
  if (acceptedProviderResponse) return 'accepted';
  if (dispatchStarted && !definitiveProviderRejection) return 'ambiguous';
  return 'safe-failure';
}

module.exports = Object.freeze({classifySmsSendFailure});
