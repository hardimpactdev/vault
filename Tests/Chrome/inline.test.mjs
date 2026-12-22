import test from "node:test";
import assert from "node:assert/strict";
const event = () => ({listeners: [], addListener(fn) {this.listeners.push(fn);}, emit(...args) {return this.listeners.map(fn => fn(...args));}});
const pause = () => new Promise(resolve => setTimeout(resolve, 8));
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
const origin = "chrome-extension://test";
const tab = {id: 7, active: true, url: "https://example.com/login"};
let inlineVisible = true;
let active = true, currentURL = tab.url, currentDocument = "document-one", fillResults = [], nativePorts = [];
function port(name = "", sender) {
  return {name, sender, onMessage: event(), onDisconnect: event(), messages: [], disconnected: false,
    postMessage(message) {this.messages.push(message);},
    disconnect() {if (!this.disconnected) {this.disconnected = true; this.onDisconnect.emit();}}};
}
globalThis.chrome = {
  runtime: {onInstalled: event(), onMessage: event(), onConnect: event(), getURL: p => `${origin}/${p}`,
    connectNative() {const value = port(); nativePorts.push(value); return value;}},
  action: {onClicked: event(), setBadgeText() {}, setTitle() {}, setPopup() {}},
  contextMenus: {onClicked: event()}, commands: {onCommand: event()},
  permissions: {onAdded: event(), onRemoved: event(), async contains() {return true;}},
  tabs: {onRemoved: event(), onUpdated: event(), onActivated: event(), async get(id) {return {...tab, id, active, url: currentURL};},
    async sendMessage(id, msg) { if (msg.action === "verify-inline") return {visible: inlineVisible}; }},
  scripting: {async getRegisteredContentScripts() {return [];}, async executeScript(options) {
    if (options.target.documentIds && options.target.documentIds[0] !== currentDocument) throw Error("Missing document");
    if (options.files) return [];
    if (options.func.name !== "pageFields") return [{documentId: currentDocument, result: currentURL === options.args[0]}];
    const operation = options.args[0];
    if (operation.startsWith("inspect")) return [{documentId: currentDocument, result: {mode: operation.includes("code") ? "code" : "login"}}];
    fillResults.push(options); return [{documentId: currentDocument, result: {filled: true}}];
  }}
};
await import("../../ChromeExtension/background.js");
const sender = () => ({tab: {...tab}, frameId: 0, documentId: currentDocument, url: currentURL, origin: new URL(currentURL).origin});
async function message(value, from = sender()) {
  return new Promise(resolve => {
    const results = chrome.runtime.onMessage.emit(value, from, resolve);
    if (!results.includes(true)) resolve(undefined);
  });
}
async function picker(mode = "login") {
  const reply = await message({action: "open-inline", mode}); assert.ok(reply.token);
  const value = port(`vault-inline:${reply.token}`, {tab, frameId: 4, documentId: "picker-document", origin,
    url: `${origin}/picker.html#${reply.token}`});
  chrome.runtime.onConnect.emit(value);
  return {value, token: reply.token};
}
const account = {id: "00000000-0000-0000-0000-000000000001", name: "Public fixture", username: "public", related: false, recent: false};
async function suggestions(value) {
  value.onMessage.emit({action: "unlock"}); await pause();
  const native = nativePorts.at(-1); const request = native.messages[0];
  native.onMessage.emit({id: request.id, status: "suggestions", suggestions: [account]}); await pause();
  return {native, request};
}
function reset() {
  chrome.tabs.onRemoved.emit(7); inlineVisible = true; active = true; currentURL = tab.url; currentDocument = "document-one";
  fillResults = []; nativePorts = [];
}
test("content requests reject subframes, missing document identity and wrong origins", async () => {
  reset();
  for (const altered of [{frameId: 9}, {documentId: null}, {origin: "https://attacker.invalid"}]) {
    assert.deepEqual(await message({action: "open-inline", mode: "login"}, {...sender(), ...altered}), {});
  }
  assert.equal(nativePorts.length, 0);
});
test("SPA requests accept the initial sender URL only for the same live document and origin", async () => {
  reset();
  const original = sender();
  currentURL = "https://example.com/password";
  const reply = await message({action: "open-inline", mode: "login"}, original);
  assert.ok(reply.token);
  await message({action: "close-inline", token: reply.token}, original);
  currentDocument = "replacement-document";
  assert.deepEqual(await message({action: "open-inline", mode: "login"}, original), {});
  currentDocument = original.documentId;
  currentURL = "https://attacker.invalid/password";
  assert.deepEqual(await message({action: "open-inline", mode: "login"}, original), {});
});
test("picker capabilities bind extension origin, tab and a single frame", async () => {
  reset(); const {value, token} = await picker();
  for (const change of [{origin: "https://example.com"}, {tab: {id: 8}}, {frameId: 0}, {}]) {
    const extra = port(`vault-inline:${token}`, {...value.sender, ...change});
    chrome.runtime.onConnect.emit(extra); assert.equal(extra.disconnected, true);
  }
  assert.equal(nativePorts.length, 0); value.disconnect();
});
test("one unlocked native session lists accounts then releases only the selected item to the original document", async () => {
  reset(); const {value} = await picker(); const {native, request} = await suggestions(value);
  assert.equal(request.mode, "list-login");
  assert.equal(value.messages[0].status, "suggestions");
  value.onMessage.emit({action: "select", itemID: "not-offered"}); await pause();
  assert.equal(native.messages.length, 1);
  value.onMessage.emit({action: "select", itemID: account.id}); await pause();
  assert.equal(native.messages[1].mode, "select"); assert.equal(nativePorts.length, 1);
  native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential: {mode: "login", username: "public", password: "fixture"}});
  native.disconnect(); await pause();
  assert.equal(fillResults.length, 1); assert.deepEqual(fillResults[0].target, {tabId: 7, documentIds: ["document-one"]});
  assert.equal(value.disconnected, true);
});
test("navigation or picker cancellation disconnects native unlock and rejects late replies", async () => {
  for (const navigation of [false, true]) {
    reset(); const {value} = await picker(); const {native, request} = await suggestions(value);
    value.onMessage.emit({action: "select", itemID: account.id}); await pause();
    if (navigation) {currentDocument = "document-two"; chrome.tabs.onUpdated.emit(7, {status: "loading"});}
    else value.onMessage.emit({action: "close"});
    native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential: {mode: "login", password: "fixture"}}); await pause();
    assert.equal(native.disconnected, true); assert.equal(fillResults.length, 0);
  }
});
test("automatic OTP requires a previously filled account in this tab and origin, attempts once per document", async () => {
  reset(); await message({action: "automatic-code"}); assert.equal(nativePorts.length, 0);
  chrome.action.onClicked.emit({...tab}); await pause();
  const native = nativePorts[0], request = native.messages[0];
  native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential: {mode: "login", password: "fixture"}}); await pause();
  currentURL = "https://other.example.com/code"; currentDocument = "other-document";
  await message({action: "automatic-code"}); assert.equal(nativePorts.length, 1);
  currentURL = "https://example.com/code"; currentDocument = "code-document";
  const pending = message({action: "automatic-code"}); await pause();
  const codeNative = nativePorts.at(-1), codeRequest = codeNative.messages[0];
  assert.equal(codeRequest.mode, "automatic-code"); assert.equal(codeRequest.allowUnlock, false); assert.equal(codeRequest.recentItemID, account.id);
  codeNative.onMessage.emit({id: codeRequest.id, status: "ok", itemID: account.id, credential: {mode: "code", code: "123456", expiresAt: Date.now() + 30000}});
  await pending; await message({action: "automatic-code"}); assert.equal(nativePorts.length, 2);
  reset();
});


test("automatic picker load reuses desktop unlock without requesting biometrics, explicit unlock opts in", async () => {
  reset(); const {value} = await picker();
  value.onMessage.emit({action: "load"}); await pause();
  const initial=nativePorts.at(-1);assert.equal(initial.messages[0].allowUnlock,false);
  initial.onMessage.emit({id:initial.messages[0].id,status:"locked"});initial.disconnect();await pause();
  assert.equal(value.messages.at(-1).status,"locked");
  value.onMessage.emit({action:"unlock"});await pause();
  const explicit=nativePorts.at(-1);assert.notEqual(initial,explicit);assert.equal(explicit.messages[0].allowUnlock,true);
  value.disconnect();
});
test("global lock drops suggestions and refuses a stale selected account", async () => {
  reset(); const {value} = await picker();const {native,request}=await suggestions(value);
  native.onMessage.emit({id:request.id,status:"locked"});native.disconnect();await pause();
  assert.equal(value.messages.at(-1).status,"locked");
  value.onMessage.emit({action:"select",itemID:account.id});await pause();
  assert.equal(native.messages.length,1);assert.equal(fillResults.length,0);reset();value.disconnect();
});


async function seedRecentAccount() {
  currentURL=tab.url;currentDocument="document-one";
  chrome.action.onClicked.emit({...tab});await pause();const native=nativePorts.at(-1),request=native.messages[0];
  native.onMessage.emit({id:request.id,status:"ok",itemID:account.id,credential:{mode:"login",password:"fixture"}});await pause();
}
test("explicit OTP unlock fills the recent account without another account selection",async()=>{
  reset();await seedRecentAccount();currentURL="https://example.com/code";currentDocument="code-document";
  const {value}=await picker("code");value.onMessage.emit({action:"unlock"});await pause();
  const native=nativePorts.at(-1),request=native.messages[0];
  assert.equal(request.mode,"automatic-code");assert.equal(request.allowUnlock,true);assert.equal(request.recentItemID,account.id);
  native.onMessage.emit({id:request.id,status:"ok",itemID:account.id,credential:{mode:"code",code:"123456",expiresAt:Date.now()+30000}});await pause();
  assert.equal(fillResults.at(-1).args[0],"code");assert.equal(value.disconnected,true);reset();
});
test("missing OTP falls back to manual choices without a second biometric request",async()=>{
  reset();await seedRecentAccount();currentURL="https://example.com/code";currentDocument="code-document";
  const {value}=await picker("code");value.onMessage.emit({action:"unlock"});await pause();
  const native=nativePorts.at(-1),request=native.messages[0];
  native.onMessage.emit({id:request.id,status:"cancelled",message:"No matching code"});native.disconnect();await pause();
  const fallback=nativePorts.at(-1).messages[0];assert.equal(fallback.mode,"list-code");assert.equal(fallback.allowUnlock,false);
  assert.equal(fillResults.length,1);value.disconnect();reset();
});

test("passive OTP picker load uses the password account without displaying choices",async()=>{
  reset();await seedRecentAccount();currentURL="https://example.com/code";currentDocument="code-document";
  const {value}=await picker("code");value.onMessage.emit({action:"load"});await pause();
  const native=nativePorts.at(-1),request=native.messages[0];
  assert.equal(request.mode,"automatic-code");assert.equal(request.allowUnlock,false);
  assert.equal(request.recentItemID,account.id);
  native.onMessage.emit({id:request.id,status:"ok",itemID:account.id,credential:{mode:"code",code:"123456",expiresAt:Date.now()+30000}});await pause();
  assert.equal(fillResults.at(-1).args[0],"code");
  assert.equal(value.messages.some(m=>m.status==="suggestions"),false);
  assert.equal(value.disconnected,true);reset();
});

test("icon updates reach only the offered account and do not replace suggestions",async()=>{
  reset();const {value}=await picker();const {native,request}=await suggestions(value);
  native.onMessage.emit({id:request.id,status:"icon",iconItemID:account.id,iconData:"aWNvbg=="});await pause();
  assert.equal(value.messages.at(-1).status,"icon");assert.equal(value.messages.at(-1).itemID,account.id);
  const count=value.messages.length;
  native.onMessage.emit({id:request.id,status:"icon",iconItemID:"not-offered",iconData:"aWNvbg=="});await pause();
  assert.equal(value.messages.length,count);
  native.onMessage.emit({id:request.id,status:"icon",iconItemID:account.id,iconData:"https://external.invalid/icon.png"});await pause();
  assert.equal(value.messages.length,count);value.disconnect();reset();
});

test("hidden or moved picker cannot unlock or release a selected credential", async () => {
  reset();let {value} = await picker();inlineVisible=false;
  value.onMessage.emit({action:"unlock"});await pause();assert.equal(nativePorts.length,0);
  reset();({value} = await picker());const {native}=await suggestions(value);
  inlineVisible=false;value.onMessage.emit({action:"select",itemID:account.id});await pause();
  assert.equal(native.messages.length,1);assert.equal(fillResults.length,0);reset();
});

test("native disconnect preserves Chrome's reason and reconnects metadata without another unlock", async () => {
  reset(); const {value} = await picker(); const {native} = await suggestions(value);
  chrome.runtime.lastError = {message: "Native host has exited."};
  native.disconnect(); delete chrome.runtime.lastError;
  assert.match(value.messages.at(-1).message, /Native host has exited/);
  await new Promise(resolve => setTimeout(resolve, 550));
  const next = nativePorts.at(-1);
  assert.notEqual(next, native);
  assert.equal(next.messages[0].mode, "list-login");
  assert.equal(next.messages[0].allowUnlock, false);
  next.onMessage.emit({id: next.messages[0].id, status: "suggestions", suggestions: [account]}); await pause();
  assert.equal(value.messages.at(-1).status, "suggestions");
  value.disconnect(); reset();
});

test("Unlock replaces an apparently live stale port and revokes its old choices", async () => {
  reset(); const {value} = await picker(); const {native, request} = await suggestions(value);
  value.onMessage.emit({action: "unlock"}); await pause();
  assert.equal(native.disconnected, true);
  const next = nativePorts.at(-1); assert.notEqual(next, native);
  assert.equal(next.messages[0].allowUnlock, true);
  native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential: {password: "public"}});
  await pause(); assert.equal(fillResults.length, 0);
  value.disconnect(); reset();
});

test("a lost selected response is never replayed and navigation cancels reconnect", async () => {
  reset(); let {value} = await picker(); let {native} = await suggestions(value);
  value.onMessage.emit({action: "select", itemID: account.id}); await pause();
  native.disconnect(); await new Promise(resolve => setTimeout(resolve, 550));
  assert.equal(nativePorts.length, 1); assert.equal(fillResults.length, 0);
  reset(); ({value} = await picker()); ({native} = await suggestions(value));
  native.disconnect(); chrome.tabs.onUpdated.emit(7, {status: "loading"});
  await new Promise(resolve => setTimeout(resolve, 550));
  assert.equal(nativePorts.length, 1); assert.equal(value.disconnected, true); reset();
});

test("unlock after idle replaces the picker's original expiry before authentication", async () => {
  reset();
  const schedule = globalThis.setTimeout, cancel = globalThis.clearTimeout;
  const timers = [];
  globalThis.setTimeout = (callback, delay, ...args) => {
    if (delay !== 120000) return schedule(callback, delay, ...args);
    const timer = {callback, cancelled: false}; timers.push(timer); return timer;
  };
  globalThis.clearTimeout = timer => {
    if (timers.includes(timer)) timer.cancelled = true; else cancel(timer);
  };
  try {
    const {value} = await picker();
    const originalExpiry = timers[0];
    value.onMessage.emit({action: "unlock"}); await pause();
    // The old deadline arrives while Touch ID is open. Only live timers fire.
    if (!originalExpiry.cancelled) originalExpiry.callback();
    assert.equal(value.disconnected, false, "an idle picker must not cancel the new unlock");
    assert.equal(originalExpiry.cancelled, true);
    const native = nativePorts.at(-1), request = native.messages[0];
    native.onMessage.emit({id: request.id, status: "suggestions", suggestions: [account]}); await pause();
    assert.equal(value.messages.at(-1).status, "suggestions");
    assert.equal(nativePorts.length, 1);
    timers[1].callback();
    assert.equal(value.disconnected, true, "the renewed attempt still expires");
  } finally {
    reset(); globalThis.setTimeout = schedule; globalThis.clearTimeout = cancel;
  }
});

test("card pickers list cards without a login hint and fill only the picked card", async () => {
  reset();
  const {value} = await picker("card");
  value.onMessage.emit({action: "unlock"}); await pause();
  const native = nativePorts.at(-1), request = native.messages[0];
  assert.equal(request.mode, "list-card"); assert.equal(request.recentItemID, null);
  const offered = {...account, name: "Public card", username: "Visa · •••• 1111 · 09/28"};
  native.onMessage.emit({id: request.id, status: "suggestions", suggestions: [offered]}); await pause();
  assert.deepEqual(value.messages.at(-1), {status: "suggestions", mode: "card", recipient: "example.com", suggestions: [offered]});
  value.onMessage.emit({action: "select", itemID: account.id}); await pause();
  assert.equal(native.messages[1].mode, "select"); assert.equal(native.messages[1].selectedItemID, account.id);
  const credential = {mode: "card", number: "4111111111111111", expMonth: "09", expYear: "2028", securityCode: "123"};
  native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential}); await pause();
  assert.equal(fillResults.length, 1);
  assert.equal(fillResults[0].args[0], "card"); assert.deepEqual(fillResults[0].args[2], credential);
});
