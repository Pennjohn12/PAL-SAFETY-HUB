import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

const firestoreRules = fs.readFileSync("firestore.staging.rules", "utf8");
const storageRules = fs.readFileSync("storage.staging.rules", "utf8");
const projectsHtml = fs.readFileSync("projects.html", "utf8");

test("Staging Firestore denies public and cross-user access", () => {
  assert.match(firestoreRules, /allow list: if false/);
  assert.match(firestoreRules, /request\.auth\.uid == userId/);
  assert.match(firestoreRules, /match \/\{document=\*\*\}[\s\S]*allow read, write: if false/);
});

test("Staging self-registration cannot grant privileged roles or self-assert synthetic markers", () => {
  assert.match(firestoreRules, /function safeEmployeeBootstrap\(userId\)[\s\S]*return signedIn\(\)/);
  assert.match(firestoreRules, /request\.auth\.token\.email != null/);
  assert.match(firestoreRules, /request\.resource\.data\.role == 'employee'/);
  assert.match(firestoreRules, /request\.resource\.data\.accessLevel == 'employee'/);
  assert.match(firestoreRules, /request\.resource\.data\.admin == false/);
  assert.match(firestoreRules, /request\.resource\.data\.isAdmin == false/);
  assert.match(firestoreRules, /allow update, delete: if false/);
  assert.match(projectsHtml, /const profilePayload = PAL_IS_STAGING/);
  const registration = projectsHtml.slice(projectsHtml.indexOf('async function doRegister()'), projectsHtml.indexOf('async function doLogout()'));
  assert.doesNotMatch(registration, /environment: 'staging'/);
  assert.doesNotMatch(registration, /synthetic: true/);
});

test("Staging Storage remains completely closed", () => {
  assert.match(storageRules, /allow read, write: if false/);
  assert.doesNotMatch(storageRules, /allow\s+(read|write):\s*if\s+true/);
});

test("Staging project reads require verified active synthetic membership", () => {
  assert.match(firestoreRules, /function activeSyntheticProfile\(\)/);
  assert.match(firestoreRules, /!\('status' in profile\(\)\) \|\| profile\(\)\.status == 'active'/);
  assert.match(firestoreRules, /profile\(\)\.get\('disabled', false\) == false/);
  assert.match(firestoreRules, /!\('accountState' in profile\(\)\) \|\| profile\(\)\.accountState == 'active'/);
  assert.match(firestoreRules, /profile\(\)\.synthetic == true/);
  assert.match(firestoreRules, /function syntheticProjectMember\(project\)/);
  assert.match(firestoreRules, /request\.auth\.uid in \[/);
  assert.match(firestoreRules, /allow get: if syntheticProjectMember\(resource\.data\)/);
  assert.match(firestoreRules, /allow list, create, update, delete: if false/);
});
