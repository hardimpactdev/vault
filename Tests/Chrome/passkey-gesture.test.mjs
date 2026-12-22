import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';

const source = await fs.readFile(new URL('../../ChromeExtension/form-policy.js', import.meta.url), 'utf8') + '\n' +
  await fs.readFile(new URL('../../ChromeExtension/browser-content.js', import.meta.url), 'utf8');
const uuid = n => `00000000-0000-0000-0000-${String(n).padStart(12, '0')}`;

// The isolated bridge alone, with a controlled clock. Messages the page would post
// are delivered by hand; worker replies are recorded or answered with a token.
function fixture() {
  const sent = [], posted = [], listeners = {}, messageListeners = [];
  let now = 1000;
  class Input {}
  class Form {
    constructor(fields) {
      this.elements = fields.map(field => Object.assign(new Input(), field, {form: this}));
      this.action = 'https://example.com/';
      this.method = 'get';
    }
  }
  const window = {postMessage(message) { posted.push(message); }};
  window.top = window;
  const scope = {window, location: {protocol: 'https:', origin: 'https://example.com', href: 'https://example.com/'},
    URL, Date, performance: {now: () => now}, innerHeight: 800, innerWidth: 1000, HTMLFormElement: Form, HTMLInputElement: Input,
    getComputedStyle: () => ({display: 'block', visibility: 'visible', opacity: '1'}),
    chrome: {runtime: {getManifest: () => ({version: 'test'}), onMessage: {addListener(fn) { messageListeners.push(fn); }, removeListener() {}},
      sendMessage: async message => {
        sent.push(message);
        if (message.action === 'passkey-offer') return {token: uuid(900 + sent.length)};
        if (message.action === 'passkey') return new Promise(() => {});
        return {};
      }}},
    addEventListener(name, fn) { if (name === 'message') listeners.message = fn; },
    removeEventListener() {},
    document: {visibilityState: 'visible', addEventListener(name, fn) { listeners[name] = fn; }, removeEventListener() {}}};
  vm.runInNewContext(source, scope);
  const flush = () => new Promise(resolve => setImmediate(resolve));
  return {sent, posted, Form,
    advance(ms) { now += ms; },
    click() { listeners.pointerdown({isTrusted: true, type: 'pointerdown'}); },
    key(key) { listeners.keydown({isTrusted: true, type: 'keydown', key}); },
    submit(form) { listeners.submit({isTrusted: true, target: form}); },
    async page(data) { listeners.message({source: window, origin: 'https://example.com', data}); await flush(); },
    async runtime(message) { for (const fn of messageListeners) fn(message); await flush(); },
    actions: () => sent.map(m => m.action)};
}
const options = JSON.stringify({publicKey: {challenge: 'AQ'}});
async function request(f, id, method = 'get') {
  await f.page({channel: 'vault-passkey-request', id, method, options});
  if (!f.posted.some(m => m.channel === 'vault-passkey-ready' && m.id === id)) return f.posted.find(m => m.id === id)?.status;
  await f.page({channel: 'vault-passkey-start', id});
  const last = f.sent.at(-1);
  if (last?.requestID !== id) return f.posted.find(m => m.channel === 'vault-passkey-response' && m.id === id)?.status ?? 'none';
  return last.action === 'passkey' ? 'explicit' : last.explicit === true ? 'passive' : 'conditional';
}
const username = {type: 'text', value: 'public', autocomplete: 'username webauthn', name: 'username', id: '',
  getClientRects: () => [{}], getBoundingClientRect: () => ({width: 200, height: 40, top: 20, left: 20, bottom: 60, right: 220})};

test('a sign-in click that submits its form, then fetches options, stays explicit', async () => {
  const f = fixture();
  f.click(); f.submit(new f.Form([username]));
  f.advance(800);
  assert.equal(await request(f, uuid(1)), 'explicit');
});
test('the same holds for Enter in the username field and for registration', async () => {
  const f = fixture();
  f.key('Enter'); f.submit(new f.Form([username]));
  f.advance(1200);
  assert.equal(await request(f, uuid(2), 'create'), 'explicit');
});
test('a login submit that saves a password still leaves the passkey its gesture', async () => {
  const f = fixture();
  const password = {...username, type: 'password', value: 'public-fixture', autocomplete: 'current-password', name: 'password'};
  const form = new f.Form([username, password]); form.method = 'post';
  f.click(); f.submit(form);
  assert.deepEqual(f.actions(), ['save-password']);
  assert.equal(await request(f, uuid(3)), 'explicit');
});
test('one gesture starts one passkey request; the next is passive', async () => {
  const f = fixture();
  f.click();
  assert.equal(await request(f, uuid(4)), 'explicit');
  await f.page({channel: 'vault-passkey-cancel', id: uuid(4)});
  assert.equal(await request(f, uuid(5)), 'passive');
});
test('no gesture, or one older than five seconds, stays passive; create falls back to Chrome', async () => {
  const f = fixture();
  assert.equal(await request(f, uuid(6)), 'passive');
  const g = fixture();
  g.click(); g.advance(5001);
  assert.equal(await request(g, uuid(7)), 'passive');
  const h = fixture();
  assert.equal(await request(h, uuid(8), 'create'), 'fallback');
  assert.ok(!h.actions().includes('passkey'));
});

test('a page cannot reopen passive offers in a loop', async () => {
  const f = fixture();
  const offer = id => f.page({channel: 'vault-passkey-offer', id, options});
  const withdraw = id => f.page({channel: 'vault-passkey-withdraw', id});
  const offers = () => f.sent.filter(m => m.action === 'passkey-offer').length;
  await offer(uuid(10)); assert.equal(offers(), 1);
  await offer(uuid(11)); assert.equal(offers(), 1, 'one passive offer at a time');
  await withdraw(uuid(10));
  for (let i = 0; i < 5; i++) { await offer(uuid(20 + i)); await withdraw(uuid(20 + i)); }
  assert.equal(offers(), 1, 'offers right after a withdraw are ignored');
  f.advance(2000); await offer(uuid(30)); assert.equal(offers(), 2);
  await withdraw(uuid(30));
  f.advance(2000); await offer(uuid(31)); assert.equal(offers(), 2, 'the wait grows');
  f.advance(2000); await offer(uuid(32)); assert.equal(offers(), 3);
  // A gestureless get() during the wait goes straight to Chrome.
  await f.runtime({action: 'passkey-offer-dismiss', requestID: uuid(32), status: 'cancelled'});
  assert.equal(await request(f, uuid(40)), 'fallback');
  // A real click is never limited, and it ends the wait.
  f.click();
  assert.equal(await request(f, uuid(41)), 'explicit');
  await f.page({channel: 'vault-passkey-cancel', id: uuid(41)});
  await offer(uuid(42)); assert.equal(offers(), 4);
});
