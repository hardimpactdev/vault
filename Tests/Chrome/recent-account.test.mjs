import test from 'node:test';
import assert from 'node:assert/strict';
import {recentAccounts} from '../../ChromeExtension/recent-account.js';
import {step1Usernames, validStep1Username} from '../../ChromeExtension/step1-username.js';
const fixture = () => {
  const data = {};
  return {data, async get(key) {return {[key]: data[key]};}, async set(value) {Object.assign(data, value);}, async remove(key) {delete data[key];}};
};
test('account reference survives worker restart in session memory without credential values', async () => {
  const storage = fixture();
  const first = recentAccounts(storage);
  const hint = {itemID:'00000000-0000-0000-0000-000000000001', origin:'https://example.com', time:Date.now()};
  await first.set(7, {...hint, password:'must-not-store', username:'must-not-store', code:'123456', seed:'must-not-store'});
  assert.deepEqual(Object.values(storage.data), [hint]);
  const restarted = recentAccounts(storage);
  assert.deepEqual(await restarted.get(7), hint);
  assert.equal(await restarted.get(8), null);
  await restarted.delete(7);
  assert.equal(await recentAccounts(storage).get(7), null);
});
test('expired and future account references are discarded', async () => {
  const storage = fixture();
  for (const time of [Date.now()-300001, Date.now()+10000]) {
    await recentAccounts(storage).set(7, {itemID:'public-fixture',origin:'https://example.com',time});
    assert.equal(await recentAccounts(storage).get(7), null);
    assert.deepEqual(storage.data, {});
  }
});

const alarmsFixture = () => {
  const due = {}; let fire;
  return {due, onAlarm: {addListener: fn => { fire = fn; }}, async create(name, {when}) {due[name] = when;}, async clear(name) {delete due[name];}, fire: name => fire({name})};
};
const step = {origin: 'https://example.com', username: 'person@example.com'};
const settled = () => new Promise(resolve => setImmediate(resolve));
test('a step-1 username is its own memory-only entry, bound to tab and exact origin', async () => {
  const storage = fixture(), alarms = alarmsFixture(), time = Date.now();
  const store = step1Usernames(storage, alarms);
  await store.set(7, {...step, time, password: 'must-not-store', itemID: 'must-not-store'});
  assert.deepEqual(storage.data, {'vault-step1:7': {...step, time}});
  assert.deepEqual(alarms.due, {'vault-step1:7': time + 300000});
  assert.deepEqual(await step1Usernames(storage, alarmsFixture()).get(7, step.origin), {...step, time}, 'survives worker suspension');
  assert.equal(await recentAccounts(storage).get(7), null, 'the account reference stays separate');
  assert.equal(await store.get(8, step.origin), null);
  assert.deepEqual(await store.get(7, step.origin), {...step, time});
  await store.delete(7); assert.deepEqual([storage.data, alarms.due], [{}, {}]);
  for (const origin of ['http://example.com', 'https://example.com:8443', 'https://id.example.com', null]) {
    await store.set(7, {...step, time}); assert.equal(await store.get(7, origin), null);
    assert.equal(await store.get(7, step.origin), null, 'another origin ends it'); assert.deepEqual(storage.data, {});
  }
});
test('a step-1 username ends five minutes after its submission, however often it is read', async () => {
  const storage = fixture(), alarms = alarmsFixture(), store = step1Usernames(storage, alarms), real = Date.now;
  let now = real(); Date.now = () => now;
  try {
    const time = now; await store.set(7, {...step, time});
    now = time + 299999; assert.ok(await store.get(7, step.origin)); assert.ok(await store.get(7, step.origin));
    now = time + 300000; assert.equal(await store.get(7, step.origin), null); assert.deepEqual(storage.data, {});
    now = time - 1; await store.set(7, {...step, time}); assert.equal(await store.get(7, step.origin), null, 'a clock that went back');
    // Nobody reads it: the alarm clears it, also in a restarted worker. Other alarms do not.
    now = time; await store.set(7, {...step, time}); alarms.fire('other'); await settled(); assert.ok(storage.data['vault-step1:7']);
    const restarted = alarmsFixture(); step1Usernames(storage, restarted); restarted.fire('vault-step1:7'); await settled();
    assert.deepEqual(storage.data, {});
  } finally { Date.now = real; }
});
test('only a trimmed username of at most 256 bytes is valid', () => {
  for (const value of ['a', 'a'.repeat(256), 'é'.repeat(128)]) assert.equal(validStep1Username(value), true);
  for (const value of ['', ' a', 'a ', 'a'.repeat(257), 'é'.repeat(129), null, undefined, 7, {}]) assert.equal(validStep1Username(value), false);
});
