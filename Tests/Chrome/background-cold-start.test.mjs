import test from "node:test";
import assert from "node:assert/strict";

// Chrome stops the worker when idle. The content message that wakes it arrives
// before chrome.permissions.contains has answered. Each case loads a fresh worker.
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
// The worker's two-minute picker and request deadlines must not keep this test process alive.
const schedule = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...rest) => { const timer = schedule(fn, ms, ...rest); if (ms >= 1000) timer.unref?.(); return timer; };
const tab = {id: 7, windowId: 1, active: true, url: "https://example.com/login"};
const sender = {tab: {id: 7}, frameId: 0, documentId: "document-1", url: tab.url, origin: "https://example.com"};
let loads = 0;

async function coldWorker({enabled = true} = {}) {
  const listeners = [], nativeRequests = [];
  let settle;
  const permission = new Promise(resolve => { settle = () => resolve(enabled); });
  const event = () => ({addListener() {}});
  globalThis.chrome = {
    runtime: {onInstalled: event(), onConnect: event(), onMessage: {addListener(fn) { listeners.push(fn); }},
      getURL: path => `chrome-extension://test/${path}`,
      connectNative() {
        let answer;
        return {onMessage: {addListener(fn) { answer = fn; }}, onDisconnect: event(), disconnect() {},
          postMessage(request) {
            nativeRequests.push(request);
            queueMicrotask(() => answer(request.mode === "save-password" ? {id: request.id, status: "saved"} :
              {id: request.id, status: "ok", passkey: "{\"id\":\"AQ\"}"}));
          }};
      }},
    permissions: {contains: () => permission, onAdded: event(), onRemoved: event()},
    action: {onClicked: event(), setBadgeText() {}, setTitle() {}, setPopup() {}},
    contextMenus: {removeAll(fn) { fn(); }, create() {}, onClicked: event()}, commands: {onCommand: event()},
    tabs: {async query() { return [tab]; }, async get() { return {...tab}; }, async sendMessage() { return {}; },
      onRemoved: event(), onUpdated: event(), onActivated: event(), onZoomChange: event()},
    windows: {onFocusChanged: event(), onBoundsChanged: event()},
    scripting: {
      async executeScript(options) {
        if (options.files) return [];
        if (options.func?.name === "pageFields") return [{documentId: "document-1", result: {mode: "login"}}];
        return [{result: true}];
      },
      async getRegisteredContentScripts() { return []; }, async registerContentScripts() {},
      async unregisterContentScripts() {}, async updateContentScripts() {}}
  };
  await import(`../../ChromeExtension/background.js?cold=${++loads}`);
  // The waking message reaches every listener at once, before the check settles.
  const send = message => new Promise(resolve => {
    for (const listener of listeners) {
      let replied = false;
      const kept = listener(message, sender, value => { if (!replied) { replied = true; resolve(value); } });
      if (kept !== true && !replied) continue;
    }
  });
  return {send, settle, nativeRequests};
}
const later = ms => new Promise(resolve => setTimeout(resolve, ms));

test("first focus after a cold start opens the picker", async () => {
  const worker = await coldWorker();
  const reply = worker.send({action: "open-inline", mode: "login"});
  await later(5); worker.settle();
  assert.match((await reply).token ?? "", /^[a-f0-9-]{36}$/);
});
test("first password save after a cold start reaches Vault", async () => {
  const worker = await coldWorker();
  const reply = worker.send({action: "save-password", username: "public", password: "public-fixture"});
  await later(5); worker.settle();
  assert.deepEqual(await reply, {status: "saved"});
  assert.equal(worker.nativeRequests[0]?.mode, "save-password");
});
test("first passkey request after a cold start is answered, not cancelled", async () => {
  const worker = await coldWorker();
  const reply = worker.send({action: "passkey", method: "create", options: "{}", requestID: "00000000-0000-0000-0000-000000000001"});
  await later(5); worker.settle();
  assert.deepEqual(await reply, {status: "ok", passkey: "{\"id\":\"AQ\"}"});
  assert.equal(worker.nativeRequests[0]?.mode, "passkey-create");
});
test("without website access the waking message is still refused", async () => {
  const worker = await coldWorker({enabled: false});
  const reply = worker.send({action: "open-inline", mode: "login"});
  await later(5); worker.settle();
  assert.deepEqual(await reply, {});
  const passkey = worker.send({action: "passkey", method: "create", options: "{}", requestID: "00000000-0000-0000-0000-000000000002"});
  assert.deepEqual(await passkey, {status: "cancelled"});
  assert.equal(worker.nativeRequests.length, 0);
});
