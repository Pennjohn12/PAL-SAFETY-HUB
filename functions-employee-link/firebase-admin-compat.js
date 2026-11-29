'use strict';

// Compatibility facade for the current Admin 12 line and a separately reviewed
// Admin 14+ probe. Dependency adoption remains a separate decision.
const admin = require('firebase-admin');
const firestoreApi = require('firebase-admin/firestore');
const authApi = require('firebase-admin/auth');
const storageApi = require('firebase-admin/storage');

const firestore = typeof admin.firestore === 'function'
  ? admin.firestore.bind(admin)
  : (...args) => firestoreApi.getFirestore(...args);
firestore.FieldValue = admin.firestore?.FieldValue || firestoreApi.FieldValue;
firestore.Timestamp = admin.firestore?.Timestamp || firestoreApi.Timestamp;

const auth = typeof admin.auth === 'function'
  ? admin.auth.bind(admin)
  : (...args) => authApi.getAuth(...args);
const storage = typeof admin.storage === 'function'
  ? admin.storage.bind(admin)
  : (...args) => storageApi.getStorage(...args);

const facade = Object.assign({}, admin, {firestore, auth, storage});
facade.initializeApp = admin.initializeApp.bind(admin);
// Preserve the legacy initialized-app guard while supporting Admin 14+'s
// modular app-discovery surface without adding auth-material or environment
// initialization behavior.
Object.defineProperty(facade, 'apps', {
  enumerable: true,
  get() {
    return Array.isArray(admin.apps)
      ? admin.apps
      : (typeof admin.getApps === 'function' ? admin.getApps() : []);
  }
});
module.exports = facade;
