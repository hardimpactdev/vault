import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';

const main = await fs.readFile(new URL('../../ChromeExtension/passkeys-main.js', import.meta.url), 'utf8');
const content = await fs.readFile(new URL('../../ChromeExtension/browser-content.js', import.meta.url), 'utf8');
const options = () => ({publicKey: {rp: {id: 'example.com', name: 'Example'},
  user: {id: new Uint8Array([1]), name: 'public'}, challenge: new Uint8Array([2]),
  pubKeyCredParams: [{type: 'public-key', alg: -7}]}});
const credential = {id: 'AQ', rawId: 'AQ', response: {clientDataJSON: 'e30', attestationObject: 'AQ'}};

// Both extension worlds, with explicit delivery of postMessage and bridge timers.
// The native call represents opening ChromeFillView; browser calls represent OS UI.
function fixture() {
  const queue = [], listeners = [], gestures = {}, timers = new Map(), native = [], browser = [];
  let nextTimer = 0, completeNative;
  const window = {postMessage(message) { queue.push(message); }};
  window.top = window;
  const shared = {window, location: {protocol: 'https:', origin: 'https://example.com'},
    addEventListener(name, listener) { if (name === 'message') listeners.push(listener); },
    removeEventListener() {}, URL, Date, performance: {now: () => 100},
    setTimeout(fn, delay) { const id = ++nextTimer; timers.set(id, {fn, delay}); return id; },
    clearTimeout(id) { timers.delete(id); }};
  const page = {...shared, isSecureContext: true, crypto: webcrypto, ArrayBuffer, Uint8Array,
    DOMException, AbortController, AbortSignal, btoa, atob,
    PublicKeyCredential: class {}, AuthenticatorAttestationResponse: class {}, AuthenticatorAssertionResponse: class {},
    navigator: {credentials: Object.fromEntries(['create', 'get'].map(method => [method, async () => {
      browser.push(method); return 'browser';
    }]))}};
  const bridge = {...shared, document: {visibilityState: 'visible',
    addEventListener(name, listener) { gestures[name] = listener; }, removeEventListener() {}},
    chrome: {runtime: {getManifest: () => ({version: 'test'}),
      onMessage: {addListener() {}, removeListener() {}},
      sendMessage(message) {
        if (message.action !== 'passkey') return Promise.resolve({});
        native.push(message);
        return new Promise(resolve => { completeNative = resolve; });
      }}}};
  vm.runInNewContext(main, page);
  vm.runInNewContext(content, bridge);
  return {page, native, browser, queue,
    gesture() { gestures.pointerdown({isTrusted: true, type: 'pointerdown'}); },
    deliver(channel) {
      const index = queue.findIndex(message => message.channel === channel);
      assert.ok(index >= 0, `missing ${channel}`);
      const data = queue.splice(index, 1)[0];
      for (const listener of listeners) listener({source: window, origin: shared.location.origin, data});
    },
    expire(delay) {
      for (const [id, timer] of [...timers]) if (timer.delay === delay) { timers.delete(id); timer.fn(); }
    },
    async complete(result) { completeNative(result); await new Promise(resolve => setImmediate(resolve)); }};
}

for (const delayed of ['request', 'ready']) test(`late ${delayed} cannot open Vault after Chrome fallback`, async () => {
  const f = fixture(); f.gesture();
  const result = f.page.navigator.credentials.create(options());
  if (delayed === 'ready') f.deliver('vault-passkey-request');
  f.expire(1500);
  assert.equal(await result, 'browser');
  if (delayed === 'request') f.deliver('vault-passkey-request');
  assert.equal(f.native.length, 0, 'a timed-out request must not open Vault');
  f.deliver('vault-passkey-ready');
  f.deliver('vault-passkey-cancel');
  assert.equal(f.native.length, 0);
  assert.deepEqual(f.browser, ['create']);
  assert.equal(f.queue.some(m => m.channel === 'vault-passkey-start'), false);
});

for (const status of ['ok', 'cancelled']) test(`Vault owns registration through ${status}, with no OS request`, async () => {
  const f = fixture(); f.gesture();
  const result = f.page.navigator.credentials.create(options());
  const outcome = status === 'ok' ? result : assert.rejects(result, {name: 'NotAllowedError'});
  f.deliver('vault-passkey-request');
  assert.equal(f.native.length, 0, 'ready must not open native UI');
  f.deliver('vault-passkey-ready');
  f.deliver('vault-passkey-start');
  assert.equal(f.native.length, 1);
  f.expire(1500);
  assert.equal(f.browser.length, 0);
  await f.complete({status, passkey: JSON.stringify(credential)});
  f.deliver('vault-passkey-response');
  await outcome;
  assert.equal(f.browser.length, 0);
});

test('abort between claim and native start cancels without starting the OS provider', async () => {
  const f = fixture(), controller = new AbortController(); f.gesture();
  const result = f.page.navigator.credentials.create({...options(), signal: controller.signal});
  const rejected = assert.rejects(result, {name: 'AbortError'});
  f.deliver('vault-passkey-request'); f.deliver('vault-passkey-ready');
  controller.abort();
  f.deliver('vault-passkey-cancel'); f.deliver('vault-passkey-start');
  await rejected;
  assert.equal(f.native.length, 0); assert.equal(f.browser.length, 0);
});

// The existing explicit “Use another provider” action completes/closes Vault first.
test('explicit provider handoff calls Chrome only after Vault finishes', async () => {
  const f = fixture(); f.gesture();
  const result = f.page.navigator.credentials.create(options());
  f.deliver('vault-passkey-request'); f.deliver('vault-passkey-ready'); f.deliver('vault-passkey-start');
  f.expire(1500);
  assert.equal(f.native.length, 1); assert.equal(f.browser.length, 0);
  await f.complete({status: 'fallback'}); f.deliver('vault-passkey-response');
  assert.equal(await result, 'browser'); assert.deepEqual(f.browser, ['create']);
});

test('registration timeout after Vault claims cancels instead of opening OS UI', async () => {
  const f = fixture(); f.gesture();
  const result = f.page.navigator.credentials.create(options());
  const rejected = assert.rejects(result, {name: 'NotAllowedError'});
  f.deliver('vault-passkey-request'); f.deliver('vault-passkey-ready'); f.deliver('vault-passkey-start');
  f.expire(120000); f.deliver('vault-passkey-cancel');
  await rejected;
  await f.complete({status: 'ok', passkey: JSON.stringify(credential)});
  assert.equal(f.browser.length, 0);
  assert.equal(f.queue.some(m => m.channel === 'vault-passkey-response'), false);
});
