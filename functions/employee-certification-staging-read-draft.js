'use strict';

// Unregistered staging transport draft. The future wrapper must pass framework
// verified request.auth, never a browser-provided identity. readAdmission is
// trusted host configuration, not headers, query parameters, or request body.
// This file initializes no providers and can only dispatch ownProjection.
const { createEmployeeCertificationProjection } = require('./employee-certification-projection');
const STAGING_PROJECT = 'pal-safety-hub-staging';
const STAGING_SERVICE = 'pal-employee-cert-read-validation';
const UID = /^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const unavailable = () => Object.assign(Error('Employee certification validation is unavailable.'), {code:'permission-denied'});

function createEmployeeCertificationStagingReadDraft({ host, readAdmission = () => null, fixtureUids = [] } = {}) {
  if (typeof readAdmission !== 'function' || !Array.isArray(fixtureUids)
      || fixtureUids.length > 2 || !fixtureUids.every(uid => typeof uid === 'string' && UID.test(uid))
      || new Set(fixtureUids).size !== fixtureUids.length) throw unavailable();
  const fixtures = new Set(fixtureUids);
  const ownProjection = typeof host?.ownProjection === 'function' ? host.ownProjection.bind(host) : null;
  function requireAdmission() {
    const config = readAdmission();
    if (!ownProjection || fixtures.size !== 2 || config?.projectId !== STAGING_PROJECT
        || config.serviceId !== STAGING_SERVICE || config.mode !== 'synthetic-fixture-only') throw unavailable();
  }
  return Object.freeze({async ownProjection(request) {
    try {
      requireAdmission();
      const auth = request?.auth;
      const data = request?.data;
      if (!auth || typeof auth.uid !== 'string' || !fixtures.has(auth.uid)
          || (data !== undefined && (!data || Object.getPrototypeOf(data) !== Object.prototype
            || Reflect.ownKeys(data).length !== 0))) throw unavailable();
      // The called host still enforces live session, identity link and ownership.
      const result = await ownProjection(auth);
      requireAdmission();
      return result;
    } catch { throw unavailable(); }
  }});
}

function createEmployeeCertificationStagingReadCandidate({ db, authApi, now, bindEmployeeSession,
  readAdmission, fixtureUids } = {}) {
  if (typeof now !== 'function' || typeof bindEmployeeSession !== 'function') throw unavailable();
  const host = { async ownProjection(auth) {
    const bound = bindEmployeeSession(auth,authApi,()=>Math.floor(Date.parse(now())/1000));
    if (bound?.auth?.uid !== auth.uid || typeof bound.authApi?.getUser !== 'function') throw unavailable();
    return createEmployeeCertificationProjection({db,authApi:bound.authApi,now})(bound.auth.uid);
  }};
  return createEmployeeCertificationStagingReadDraft({host, readAdmission, fixtureUids});
}

module.exports = { createEmployeeCertificationStagingReadDraft, createEmployeeCertificationStagingReadCandidate };
