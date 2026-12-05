import {createPrivilegedSmsMfaController} from './privileged-sms-mfa.js';
import {createPrivilegedSmsMfaSdkAdapter} from './privileged-sms-mfa-sdk-adapter.js';

// Inactive app composition. Only an actual password-sign-in MFA error can be
// offered. Sending and verification each require a separate explicit action.
// Auth's existing observer owns app entry; no fabricated UserCredential, local
// fresh-MFA claim, enrollment, automatic resend, storage or SDK import here.
export function createSensitiveDocumentMfaChallenge({app, auth, sdk,
  readActivationMode, captureContext, verifierFactory, publish, clearCode,
  now = () => Math.floor(Date.now() / 1000)} = {}) {
  if ([readActivationMode, captureContext, publish, clearCode, now].some(p => typeof p !== 'function')) {
    throw Error('Protected sign-in is unavailable.');
  }
  const messages = Object.freeze({
    idle: '', offered: 'This account needs its existing second verification step. Choose Send code to continue.',
    sending: 'Requesting a verification code. Do not send another request.',
    code: 'Enter the verification code for your existing sign-in method.',
    verifying: 'Checking the code. Do not submit it again.',
    'awaiting-auth': 'Verification submitted. Wait for PAL to finish signing in.',
    blocked: 'The sign-in outcome is unconfirmed. Do not submit again. Reload before a fresh sign-in.',
    unavailable: 'Protected sign-in is unavailable. No additional sign-in was started.'
  });
  let phase = 'idle', flow = null, controller = null, adapter = null, busy = false, retired = false;
  const used = new WeakSet();
  const enabled = () => {
    try { return readActivationMode() === 'enabled' && app?.options?.projectId === 'pal-safety-hub-staging'
      && auth?.app === app && typeof auth.name === 'string' && auth.name.length > 0; } catch { return false; }
  };
  const current = saved => {
    try { return saved !== null && saved === flow && !retired && enabled() && saved.context.current() === true; }
    catch { return false; }
  };
  const emptyCode = () => {try { clearCode(); return true; } catch { return false; }};
  const view = () => Object.freeze({phase, message: messages[phase],
    visible: phase !== 'idle', canSend: phase === 'offered' && !busy,
    canVerify: phase === 'code' && !busy, codeRequired: phase === 'code'});
  function show(next) {phase = next; try { publish(view()); } catch { /* No authority comes from rendering. */ }}
  function recoveryBlocked() {
    try { return adapter !== null && adapter.getRecoveryState() !== 'ready'; } catch { return true; }
  }
  async function cleanup() {
    try { if (controller) await controller.cancel(); }
    catch { show('blocked'); return false; }
    if (busy || recoveryBlocked()) {show('blocked'); return false;}
    if (controller && controller.view().phase !== 'idle') {show('blocked'); return false;}
    return true;
  }
  async function retire() {
    retired = true;
    if (flow) {flow.error = null; flow.context = null;} flow = null;
    const cleared = emptyCode();
    const clean = await cleanup();
    if (clean && cleared) {retired = false; show('idle'); return true;}
    show('blocked'); return false;
  }
  function prepare() {
    if (controller) return;
    adapter = createPrivilegedSmsMfaSdkAdapter({auth, sdk, now,
      verifierFactory: async input => {
        const saved = flow;
        if (!current(saved) || auth.currentUser !== null) throw Error('Protected sign-in is unavailable.');
        const made = await verifierFactory(input);
        if (!current(saved) || auth.currentUser !== null) {
          retired = true;
          // Existing cancel marks the owned adapter flow canceled immediately.
          // Its busy-resource cleanup may defer; return the late verifier so the
          // adapter can own it, refuse SMS and clear it after its effect settles.
          await controller.cancel();
        }
        return made;
      }});
    // Enrollment/first-factor providers intentionally omitted: their existing
    // adapter defaults deny. No new identity or eligibility rule is supplied.
    controller = createPrivilegedSmsMfaController({enabled: true, adapter, now});
  }
  return Object.freeze({
    view,
    blocksPasswordLogin() {return busy || retired || ['offered', 'sending', 'code', 'verifying', 'awaiting-auth', 'blocked'].includes(phase);},
    offer(error) {
      if (busy || retired || phase !== 'idle' || !enabled()) return false;
      try {
        if (auth.currentUser !== null || !error || typeof error !== 'object' || used.has(error)
          || error.code !== 'auth/multi-factor-auth-required'
          || error.customData?.operationType !== 'signIn' || error.customData?.appName !== auth.name) return false;
        const context = captureContext();
        if (typeof context?.current !== 'function' || context.current() !== true || !emptyCode()) return false;
        flow = {context, error}; retired = false;
        if (!current(flow) || auth.currentUser !== null) {flow = null; return false;}
        used.add(error); show('offered'); return true;
      } catch {return false;}
    },
    async send() {
      if (busy || phase !== 'offered') return view();
      const saved = flow;
      if (!current(saved) || auth.currentUser !== null) {await retire(); return view();}
      busy = true; show('sending');
      try {
        prepare();
        const error = saved.error; saved.error = null;
        await controller.beginChallenge({kind: 'sign-in', error});
        if (!current(saved) || auth.currentUser !== null) retired = true;
        else phase = 'code';
      } catch {retired = true;}
      finally {
        busy = false;
        if (retired || !current(saved)) await retire(); else show(phase);
      }
      return view();
    },
    async verify(value) {
      if (busy || phase !== 'code') {emptyCode(); return view();}
      const saved = flow;
      // The code is supplied for this action only. Erase the input before any
      // SDK effect and never put it in view state, errors, receipts or storage.
      const cleared = emptyCode();
      if (!cleared || !current(saved) || auth.currentUser !== null) {await retire(); return view();}
      busy = true; show('verifying');
      try {
        await controller.confirmChallenge({smsCode: value});
        value = null;
        if (!current(saved)) retired = true;
        // This is not permission to enter the app, nor proof of fresh MFA.
        // The normal Auth observer handles the actual signed-in user.
        else phase = 'awaiting-auth';
      } catch {retired = true;}
      finally {
        value = null; busy = false;
        if (retired || !current(saved)) await retire(); else show(phase);
      }
      return view();
    },
    async cancel() {if (!flow && !busy && phase === 'idle') return true; return retire();},
    async accountChanged() {if (!flow && !busy && phase === 'idle') return true; return retire();},
    async navigationChanged() {if (!flow && !busy && phase === 'idle') return true; return retire();}
  });
}
