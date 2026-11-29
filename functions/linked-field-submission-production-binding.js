'use strict';

const {createLinkedFieldSubmissionTransaction} = require('./linked-field-submission-transaction');
const {reviewInspection} = require('./linked-field-completion-policy');
const deny = () => { throw new Error('LINKED_FIELD_SUBMISSION_PROVIDER_DENIED'); };
function own(object,key) {
  const d=Object.getOwnPropertyDescriptor(object,key);
  if (!d || !Object.hasOwn(d,'value')) return deny();
  return d.value;
}

// Unwired fixed SDK-shaped timestamp binding. The server must supply classes
// from its exact reviewed SDK instance; injection is NOT provenance attestation.
// No SDK import, app initialization, default identity or network access here.
// Strict representation matches reviewed retained Firestore9.3.1 Timestamp;
// other versions/representations require review rather than a permissive fallback.
function createLinkedFieldTimestampProviders({Timestamp,FieldValue}={}) {
  try {
    if (typeof Timestamp !== 'function' || typeof FieldValue !== 'function') return deny();
    const prototype=own(Timestamp,'prototype');
    const seconds=Object.getOwnPropertyDescriptor(prototype,'seconds');
    const nanos=Object.getOwnPropertyDescriptor(prototype,'nanoseconds');
    const make=own(FieldValue,'serverTimestamp');
    if (typeof seconds?.get !== 'function' || typeof nanos?.get !== 'function' || typeof make !== 'function') return deny();
    const secondsGetter=seconds.get, nanosGetter=nanos.get;
    return Object.freeze({serverTimestamp:()=>{
      try {
        const value=make.call(FieldValue);
        if (!value || !(value instanceof FieldValue)) return deny();
        return value;
      } catch { return deny(); }
    },readTimestamp:value=>{
      try {
        if (!value || Object.getPrototypeOf(value) !== prototype
            || Reflect.ownKeys(value).length !== 2) return deny();
        // Reject shadow getters/methods/extra properties before invoking the
        // captured SDK getters. Never call a stored toMillis/toJSON method.
        const s=own(value,'_seconds'), n=own(value,'_nanoseconds');
        if (!Number.isSafeInteger(s) || s < 0 || s > 253402300799
            || !Number.isInteger(n) || n < 0 || n > 999999999
            || secondsGetter.call(value) !== s || nanosGetter.call(value) !== n) return deny();
        return Object.freeze({seconds:s,nanoseconds:n});
      } catch { return deny(); }
    }});
  } catch { return deny(); }
}

function createLinkedFieldSubmissionProductionBinding(options) {
  try {
    const keys=['db','authApi','Timestamp','FieldValue'];
    if (!options || typeof options !== 'object' || Array.isArray(options)
        || ![Object.prototype,null].includes(Object.getPrototypeOf(options))
        || Reflect.ownKeys(options).length !== keys.length) return deny();
    const values=Object.fromEntries(keys.map(key=>{
      const d=Object.getOwnPropertyDescriptor(options,key);
      if (!d?.enumerable || !Object.hasOwn(d,'value')) return deny();
      return [key,d.value];
    }));
    const timestamps=createLinkedFieldTimestampProviders(values);
    return createLinkedFieldSubmissionTransaction({db:values.db,authApi:values.authApi,
      reviewInspection,...timestamps});
  } catch { return deny(); }
}

module.exports={createLinkedFieldTimestampProviders,createLinkedFieldSubmissionProductionBinding};
