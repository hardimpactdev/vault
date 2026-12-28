import test from 'node:test';
import assert from 'node:assert/strict';
import {recentAccounts} from '../../ChromeExtension/recent-account.js';
import {step1Usernames} from '../../ChromeExtension/step1-username.js';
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

// Chrome keeps alarms and session storage when it stops the worker, but no timer or variable.
const clock=()=>{const alarms=new Map();return {alarms,async create(name,{when}){alarms.set(name,when);},async clear(name){alarms.delete(name);}};};
test('an expired step-1 username is removed by an alarm after the worker stopped, without any other event',async()=>{
  const storage=fixture(),alarms=clock(),origin='https://example.com',now=Date.now,start=now(),at=ms=>{Date.now=()=>start+ms;};
  // Chrome starts a new worker for the alarm and hands it the name only.
  const fire=async()=>{const [name]=alarms.alarms.keys(),worker=step1Usernames(storage,alarms);await worker.expire(worker.alarmTab(name));};
  try {
    at(0);await step1Usernames(storage,alarms).set(7,{origin,username:'first'});
    assert.deepEqual([...alarms.alarms],[['vault-step1-username:7',start+300000]]);
    at(200000);await step1Usernames(storage,alarms).set(7,{origin,username:'second'});
    assert.deepEqual([...alarms.alarms.values()],[start+500000],'the newer username has the only alarm');
    at(300000);await fire();assert.equal(storage.data['vault-step1-username:7'].username,'second','an earlier alarm leaves it');
    assert.deepEqual([...alarms.alarms.values()],[start+500000]);
    at(500000);await fire();assert.deepEqual(storage.data,{});assert.equal(alarms.alarms.size,0);
    await step1Usernames(storage,alarms).set(7,{origin,username:'third'});await step1Usernames(storage,alarms).delete(7);
    assert.equal(alarms.alarms.size,0,'nothing left to wake for');assert.equal(step1Usernames().alarmTab('other'),null);
  } finally {Date.now=now;}
});
test('a typed step-1 username has its own key, one tab, one origin and five minutes',async()=>{
  const storage=fixture(),origin='https://example.com',store=step1Usernames(storage);
  await store.set(7,{origin,username:'public@example.com',password:'must-not-store'});
  const [[key,value]]=Object.entries(storage.data);
  assert.equal(key,'vault-step1-username:7');assert.deepEqual(Object.keys(value),['origin','username','time']);
  assert.equal((await step1Usernames(storage).get(7,origin)).username,'public@example.com','survives a worker restart');
  assert.equal(await store.get(8,origin),null);assert.equal(await recentAccounts(storage).get(7),null);
  assert.equal(await store.get(7,'https://example.com:8443'),null);assert.deepEqual(storage.data,{});
  assert.equal(await store.get(7,origin),null,'another origin ended it');
  await store.set(7,{origin,username:'public'});await store.delete(7);assert.equal(await store.get(7,origin),null);
  const now=Date.now;
  try {
    await store.set(7,{origin,username:'public'});const start=now();
    Date.now=()=>start+299000;assert.ok(await store.get(7,origin));
    Date.now=()=>start+300001;assert.equal(await store.get(7,origin),null);assert.deepEqual(storage.data,{});
  } finally {Date.now=now;}
});
