import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';

const suggestions = {status: 'suggestions', suggestions: [{id: 'public', name: 'GitHub', username: 'demo@example.com'}], passwordTools: true};
function fixture(state = 'matches') {
  const body = {append() {}};
  const context = vm.createContext({studioFixture: {state, initial: suggestions, suggestions}, document: {getElementById: () => null, createElement: () => ({setAttribute() {}}), body}, addEventListener() {}, setInterval, clearInterval, setTimeout});
  vm.runInContext('window = globalThis; parent = window', context);
  vm.runInContext(readFileSync(new URL('../../Studio/Web/adapter.js', import.meta.url), 'utf8'), context);
  return context;
}
test('picker selection fills public credentials and closes', () => {
  const context = fixture(); let filled, closed = false;
  context.studioHandlePicker({action: 'select', itemID: 'public'}, {fill: value => filled = value, close: () => closed = true});
  assert.equal(filled.username, 'demo@example.com'); assert.equal(filled.password, 'public-demo-password'); assert.ok(closed);
});
test('locked preview unlocks, generates a password, and completes a save', () => {
  const context = fixture('locked'); const messages = []; let filled;
  const effects = {emit: value => messages.push(value), fill: value => filled = value, close() {}};
  context.studioHandlePicker({action: 'unlock'}, effects);
  assert.equal(messages.at(-1).status, 'suggestions');
  context.studioHandlePicker({action: 'generate'}, effects);
  assert.ok(filled.password.length >= 20); assert.equal(messages.at(-1).status, 'password-filled');
  context.studioHandlePicker({action: 'prepare-save'}, effects);
  assert.equal(messages.at(-1).status, 'save-review');
  context.studioHandlePicker({action: 'save', username: 'demo@example.com'}, effects);
  assert.equal(messages.at(-1).status, 'saved');
});
test('permission and connection changes are local to each preview', async () => {
  const first = fixture('permission'), second = fixture('permission');
  assert.equal(await first.chrome.permissions.contains(), false);
  assert.equal(await first.chrome.permissions.request(), true);
  assert.equal(await first.chrome.permissions.contains(), true);
  assert.equal(await second.chrome.permissions.contains(), false);
  assert.equal((await first.chrome.runtime.sendNativeMessage('unused', {id:'one'})).status, 'error');
  const retry = await first.chrome.runtime.sendNativeMessage('unused', {id:'two'});
  assert.equal(retry.status, 'ready'); assert.equal(retry.id, 'two');
});

test('field focus preserves a disconnected picker until Retry reloads it', () => {
  const callbacks = new Map(), sent = [];
  const element = () => ({style: {}, value: '', events: {}, addEventListener(name, callback) { this.events[name] = callback; },
    getBoundingClientRect: () => ({left: 140, top: 190, bottom: 232, width: 340})});
  const username = element(), password = element(), picker = element(), attributes = new Map();
  picker.contentWindow = {postMessage: message => sent.push(message)};
  picker.getAttribute = name => attributes.get(name);
  picker.removeAttribute = name => attributes.delete(name);
  Object.defineProperty(picker, 'src', {set: value => attributes.set('src', value)});
  username.focus = () => username.events.focus?.();
  const elements = {picker, username, password, result: element(), reopen: element(), login: element()};
  const context = vm.createContext({studioFixture: {state: 'disconnected', initial: {status: 'locked'}, suggestions},
    innerWidth: 620, innerHeight: 640, setTimeout: callback => callback(),
    document: {getElementById: id => elements[id], querySelector: () => element(), addEventListener() {}},
    addEventListener: (name, callback) => { const list = callbacks.get(name) ?? []; list.push(callback); callbacks.set(name, list); }});
  vm.runInContext('window = globalThis; parent = window', context);
  vm.runInContext(readFileSync(new URL('../../Studio/Web/adapter.js', import.meta.url), 'utf8'), context);
  vm.runInContext(readFileSync(new URL('../../Studio/Web/context.js', import.meta.url), 'utf8'), context);
  username.focus(); // A native window activation may focus the same field again.
  const receive = data => callbacks.get('message').forEach(callback => callback({source: picker.contentWindow, data}));
  receive({studioRequest: {action: 'load'}});
  assert.equal(sent.at(-1).studioDisconnect, true);
  receive({action: 'vault-picker-retry'});
  assert.match(attributes.get('src'), /picker\.html\?reconnect=1/);
  receive({studioRequest: {action: 'load'}});
  assert.equal(sent.at(-1).studioResponse.status, 'suggestions');
});
