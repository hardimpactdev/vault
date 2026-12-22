import test from "node:test";
import assert from "node:assert/strict";

// A page that never answers a script must fail its fill and free the lock for the next one.
let clicked, hang = true, calls = 0, filled = 0;
const session = {};
const tab = {id: 7, active: true, url: "https://example.com/login"};
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
globalThis.chrome = {
  runtime: {onInstalled: {addListener() {}}, onMessage: {addListener() {}}, getURL: p => `chrome-extension://test/${p}`,
    connectNative() {
      let callback;
      return {onMessage: {addListener(fn) { callback = fn; }}, onDisconnect: {addListener() {}}, disconnect() {},
        postMessage(request) { queueMicrotask(() => callback({id: request.id, status: "ok", itemID: "00000000-0000-0000-0000-000000000001",
          credential: {mode: "login", password: "public-fixture"}})); }};
    }},
  action: {onClicked: {addListener(fn) { clicked = fn; }}, setBadgeText() {}, setTitle() {}, setPopup() {}},
  contextMenus: {removeAll(fn) { fn(); }, create() {}, onClicked: {addListener() {}}}, commands: {onCommand: {addListener() {}}},
  storage: {session: {async get(key) { return {[key]: session[key]}; }, async set(update) { Object.assign(session, update); }, async remove(key) { delete session[key]; }}},
  tabs: {async query() { return [tab]; }, onRemoved: {addListener() {}}, async get() { return {...tab}; }},
  scripting: {executeScript(options) {
    if (options.files) return Promise.resolve([]);
    calls++;
    if (hang) return new Promise(() => {});
    if (options.args?.[0] === "inspect") return Promise.resolve([{documentId: "document", result: {mode: "login"}}]);
    filled++; return Promise.resolve([{result: {filled: true}}]);
  }}
};
await import("../../ChromeExtension/background.js");
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

test("a page that never answers releases the fill lock and is logged", async t => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  clicked(tab); await flush();
  assert.equal(calls, 1);
  clicked(tab); await flush();
  assert.equal(calls, 1, "a second fill waits while the first runs");
  t.mock.timers.tick(15000); await flush();
  const entries = session["vault-diagnostics"] ?? [];
  assert.equal(entries.at(-1)?.area, "fill");
  assert.match(entries.at(-1)?.message, /did not respond/);
  hang = false;
  clicked(tab); await flush();
  t.mock.timers.tick(10); await flush();
  assert.equal(filled, 1, "the next fill runs");
});
