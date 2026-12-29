import test from "node:test";
import assert from "node:assert/strict";
const event = () => ({listeners: [], addListener(fn) {this.listeners.push(fn);}, emit(...args) {return this.listeners.map(fn => fn(...args));}});
const pause = () => new Promise(resolve => setTimeout(resolve, 8));
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
const origin = "chrome-extension://test";
const tab = {id: 7, active: true, url: "https://example.com/login"};
let inlineVisible = true;
let active = true, currentURL = tab.url, currentDocument = "document-one", fillResults = [], nativePorts = [], fillOutcome = {filled: true};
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
    fillResults.push(options); return [{documentId: currentDocument, result: fillOutcome}];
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
  fillResults = []; nativePorts = []; fillOutcome = {filled: true};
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

const second = {...account, id: "00000000-0000-0000-0000-000000000002", name: "Second fixture"};
async function usernamePicker(query = "", field = "username") {
  reset();
  const {token} = await message({action: "open-inline", mode: "login", field, query}); assert.ok(token);
  const value = port(`vault-inline:${token}`, {tab, frameId: 4, documentId: "picker-document", origin, url: `${origin}/picker.html#${token}`});
  chrome.runtime.onConnect.emit(value); value.onMessage.emit({action: "load"}); await pause();
  const native = nativePorts.at(-1), request = native.messages[0];
  const reply = (suggestions, totalCount = suggestions.length) => native.onMessage.emit({id: request.id, status: "suggestions", suggestions, totalCount});
  return {value, token, native, request, reply, select: itemID => value.onMessage.emit({action: "select", itemID}),
    invalidate: (from, edit) => message({action: "invalidate-inline", token, edit}, from), filter: (query, from, edit) => message({action: "filter-inline", token, query, edit}, from),
    filters: () => native.messages.filter(m => m.mode === "filter").map(m => m.query), lists: () => value.messages.filter(m => m.status === "suggestions"),
    selects: () => native.messages.filter(m => m.mode === "select").map(m => m.selectedItemID)};
}
test("a username picker opens with the typed text and refines on the same native request", async () => {
  const p = await usernamePicker("  pub ");
  assert.equal(p.request.mode, "list-login"); assert.equal(p.request.query, "pub");
  p.reply([account, second], 55); await pause();
  assert.equal(p.lists()[0].totalCount, 55); assert.equal(p.lists()[0].filterUpdate, undefined);
  await p.filter("second");
  assert.deepEqual(p.native.messages[1], {version: 1, id: p.request.id, url: tab.url, mode: "filter", choose: true, query: "second"});
  p.reply([second]); await pause();
  assert.equal(p.lists()[1].filterUpdate, true); assert.equal(p.lists()[1].totalCount, 1);
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), [], "no longer offered");
  await p.filter("none"); p.reply([]); await pause(); assert.deepEqual(p.lists()[2].suggestions, []);
  await p.filter(""); assert.equal(p.filters().at(-1), ""); p.reply([account, second]); await pause();
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), [account.id]);
  assert.equal(nativePorts.length, 1); p.value.disconnect();
});
test("typing invalidates the offer before any filter is sent and stops a pick that is still checked", async () => {
  const p = await usernamePicker(); p.reply([account]); await pause();
  await p.invalidate(); assert.equal(p.value.messages.at(-1).status, "filtering");
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), []); assert.deepEqual(p.filters(), []);
  await p.filter("pub"); p.reply([account]); await pause();
  p.select(account.id); await p.invalidate(); await pause(); assert.deepEqual(p.selects(), []);
  // The filter that follows restores a usable list.
  await p.filter("publ"); p.reply([account]); await pause();
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), [account.id]);
  p.value.disconnect();
});
const delivered = request => ({id: request.id, status: "ok", itemID: account.id, credential: {mode: "login", username: "public", password: "fixture"}});
// The edit comes at each point between dispatch and the write. Whatever the point, the pick
// is dead, nothing is written, remembered or submitted, and the newest text can be picked for.
for (const moment of ["before the reply", "during the page check", "during the fill"]) test(`an edit ${moment} withdraws a pick Vault already has`, async () => {
  const p = await usernamePicker("pub"); p.reply([account]); await pause();
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), [account.id]);
  const ok = () => p.native.onMessage.emit(delivered(p.request));
  if (moment === "before the reply") {
    await p.invalidate(undefined, 1); assert.equal(p.native.disconnected, true); assert.equal(p.value.messages.at(-1).status, "filtering"); ok();
  } else if (moment === "during the page check") { ok(); await p.invalidate(undefined, 1); }
  else { // The page saw the edit first; its message is still on the way.
    fillOutcome = {superseded: true}; ok(); await pause();
    assert.equal(fillResults.length, 1); assert.deepEqual([fillResults[0].args[3].replaceUsernameToken, fillResults[0].args[3].pickedEdit], [p.token, 0]);
    fillResults = []; fillOutcome = {filled: true}; await p.invalidate(undefined, 1);
  }
  await pause(); assert.equal(fillResults.length, 0); assert.equal(p.value.disconnected, false);
  assert.ok(!p.value.messages.some(m => m.status === "error"));
  p.select(account.id); await pause(); assert.equal(nativePorts.length, 1, "waits for the finished text");
  await p.filter("publ", undefined, 1); await p.filter("publi", undefined, 2); await pause();
  assert.equal(nativePorts.length, 2); const next = nativePorts[1], request = next.messages[0];
  assert.deepEqual([request.mode, request.query, request.allowUnlock, request.recentItemID], ["list-login", "publi", false, null], "no unlock and no remembered account");
  next.onMessage.emit({id: request.id, status: "suggestions", suggestions: [account]}); await pause();
  if (moment === "before the reply") { ok(); await pause(); assert.equal(fillResults.length, 0); }
  p.select(account.id); await pause(); assert.equal(next.messages.at(-1).mode, "select");
  next.onMessage.emit(delivered(request)); await pause();
  assert.equal(fillResults.length, 1); assert.equal(fillResults[0].args[3].pickedEdit, 2); assert.equal(p.value.disconnected, true); reset();
});
test("one filter is in flight, only the newest text follows, and superseded replies are never shown", async () => {
  const p = await usernamePicker();
  await p.filter("a"); await p.filter("ab"); assert.deepEqual(p.filters(), [], "the first list is still loading");
  p.reply([account]); await pause(); assert.equal(p.lists().length, 0); assert.deepEqual(p.filters(), ["ab"]);
  await p.filter("abc"); await p.invalidate(); await p.filter("abcd"); assert.deepEqual(p.filters(), ["ab"]);
  p.reply([account]); await pause(); assert.equal(p.lists().length, 0); assert.deepEqual(p.filters(), ["ab", "abcd"]);
  p.select(account.id); await pause(); assert.deepEqual(p.selects(), []);
  p.reply([second]); await pause(); assert.deepEqual(p.lists().map(m => m.suggestions[0].id), [second.id]);
  // A reply that arrives while the user is still typing waits for that text.
  await p.filter("x"); await p.invalidate(); p.reply([account]); await pause();
  assert.equal(p.lists().length, 1); assert.deepEqual(p.filters(), ["ab", "abcd", "x"]);
  await p.filter("xy"); assert.equal(p.filters().at(-1), "xy");
  // Typing between the reply and the page check withdraws it as well.
  p.reply([account]); await p.invalidate(); await pause(); assert.equal(p.lists().length, 1);
  p.value.disconnect();
});
test("icons of a replaced list, and replies after dismissal or a field change, are discarded", async () => {
  const p = await usernamePicker(); p.reply([account]); await pause();
  const icon = () => p.native.onMessage.emit({id: p.request.id, status: "icon", iconItemID: account.id, iconData: "aWNvbg=="});
  const icons = () => p.value.messages.filter(m => m.status === "icon").length;
  icon(); await pause(); assert.equal(icons(), 1);
  await p.invalidate(); icon(); await pause(); assert.equal(icons(), 1);
  await p.filter("pub"); icon(); p.reply([account]); icon(); await pause(); assert.equal(icons(), 2, "only the icon after the new list");
  icon(); await p.invalidate(); await pause(); assert.equal(icons(), 2);
  // A slow page check must not carry an old icon over to the new list.
  await p.filter("publi"); const get = chrome.tabs.get; let release;
  chrome.tabs.get = async id => { chrome.tabs.get = get; await new Promise(resolve => { release = resolve; }); return get(id); };
  icon(); chrome.tabs.get = get; p.reply([account]); await pause(); release?.(); await pause(); assert.equal(icons(), 2);
  await p.filter("publ");
  const next = await message({action: "open-inline", mode: "login", field: "password"}); assert.ok(next.token);
  assert.equal(p.native.disconnected, true); const count = p.value.messages.length;
  p.reply([account]); icon(); await p.filter("late"); await pause();
  assert.equal(p.value.messages.length, count); assert.equal(p.filters().length, 3);
  await message({action: "close-inline", token: next.token});
});
test("only the exact document of a username picker can filter it, and long text is cut to the native limit", async () => {
  const p = await usernamePicker(); p.reply([account]); await pause(); const count = p.value.messages.length;
  for (const altered of [{frameId: 3}, {documentId: "other"}, {tab: {id: 8}}, {origin: "https://attacker.invalid"}]) {
    await p.invalidate({...sender(), ...altered}); await p.filter("stolen", {...sender(), ...altered});
  }
  assert.equal(p.value.messages.length, count); assert.deepEqual(p.filters(), []);
  await p.filter("é".repeat(200)); assert.equal(p.filters()[0], "é".repeat(128)); p.reply([]); await pause();
  await p.filter({text: "x"}); assert.equal(p.filters()[1], ""); p.value.disconnect();
  const q = await usernamePicker("public-secret", "password"); assert.equal("query" in q.request, false);
  q.reply([account]); await pause(); await q.filter("public-secret"); assert.deepEqual(q.filters(), []); q.value.disconnect();
});
test("a retry lists the newest text, and a filter without a reply reconnects", async () => {
  const p = await usernamePicker(); p.reply([account]); await pause();
  await p.filter("pub"); p.native.disconnect(); await p.filter("publ");
  p.value.onMessage.emit({action: "load"}); await pause();
  const next = nativePorts.at(-1); assert.notEqual(next, p.native);
  assert.equal(next.messages[0].mode, "list-login"); assert.equal(next.messages[0].query, "publ"); assert.equal(next.messages[0].allowUnlock, false);
  next.onMessage.emit({id: next.messages[0].id, status: "suggestions", suggestions: [account]}); await pause();
  assert.equal(p.lists().at(-1).filterUpdate, undefined, "a new list settles in full");
  p.value.disconnect();
});
test("only a pick in a username picker may replace typed text", async () => {
  for (const [mode, field] of [["login", "username"], ["login", "password"], ["login", undefined], ["code", "username"], ["card", "username"]]) {
    reset(); const {token} = await message({action: "open-inline", mode, field});
    const value = port(`vault-inline:${token}`, {tab, frameId: 4, documentId: "picker-document", origin, url: `${origin}/picker.html#${token}`});
    chrome.runtime.onConnect.emit(value); const {native, request} = await suggestions(value);
    value.onMessage.emit({action: "select", itemID: account.id}); await pause();
    native.onMessage.emit({id: request.id, status: "ok", itemID: account.id, credential: {mode, username: "public", password: "fixture"}}); await pause();
    const options = fillResults[0].args[3];
    assert.equal(options.replaceUsernameToken, mode === "login" && field === "username" ? token : undefined, `${mode} ${field}`);
    assert.equal(options.automaticPassword, false);
  }
  reset(); chrome.action.onClicked.emit({...tab}); await pause();
  const native = nativePorts[0];
  native.onMessage.emit({id: native.messages[0].id, status: "ok", itemID: account.id, credential: {mode: "login", password: "fixture"}}); await pause();
  assert.equal("replaceUsernameToken" in fillResults[0].args[3], false, "toolbar"); reset();
});
test("the worker passes the full list height on and ignores numbers that are not heights", async () => {
  const p = await usernamePicker(), sent = [], original = chrome.tabs.sendMessage;
  chrome.tabs.sendMessage = async (id, msg) => { if (msg.action === "resize-inline") sent.push(msg.height); return original(id, msg); };
  try { for (const height of [900, -5, NaN, Infinity, "80", undefined]) p.value.onMessage.emit({action: "resize", height}); }
  finally { chrome.tabs.sendMessage = original; }
  assert.deepEqual(sent, [900, 40]); p.value.disconnect();
});

// Step 1 of a multi-step login (security-review/70).
const remember = (username = "person@example.com", from = sender(), time = Date.now()) => message({action: "remember-step1-username", username, time}, from);
async function passwordPicker() {
  const {token} = await message({action: "open-inline", mode: "login", field: "password"}); assert.ok(token);
  const value = port(`vault-inline:${token}`, {tab, frameId: 4, documentId: "picker-document", origin, url: `${origin}/picker.html#${token}`});
  chrome.runtime.onConnect.emit(value); value.onMessage.emit({action: "load"}); await pause();
  const native = nativePorts.at(-1), request = native.messages[0];
  return {value, token, native, request, reply: (suggestions, extra) => native.onMessage.emit({id: request.id, status: "suggestions", suggestions, ...extra}),
    showAll: () => value.onMessage.emit({action: "show-all"}), last: () => value.messages.filter(m => m.status === "suggestions").at(-1)};
}
const scope = ({request}) => [request.field, request.usernameHint, request.showAll, request.recentItemID];
async function pickStepOne() {
  fillOutcome = {filled: true, loginStage: "username"}; await seedRecentAccount(); fillOutcome = {filled: true}; nativePorts = [];
}
test("a submitted step-1 username narrows this tab's password list on the same origin only", async () => {
  reset(); let p = await passwordPicker();
  assert.deepEqual(scope(p), ["password", undefined, true, null], "no step 1: every login"); p.value.disconnect();
  await remember(); currentURL = "https://example.com/challenge"; currentDocument = "step-two";
  p = await passwordPicker(); assert.deepEqual(scope(p), ["password", "person@example.com", undefined, null]); p.value.disconnect();
  // A username list never uses it.
  const q = await usernamePicker(); assert.deepEqual(scope(q), ["username", undefined, undefined, null]); q.value.disconnect();
  for (const visit of [async () => { (await passwordPicker()).value.disconnect(); }, async () => chrome.tabs.onUpdated.emit(7, {status: "loading", url: currentURL}, {url: currentURL})]) {
    currentURL = tab.url; await remember(); currentURL = "https://id.example.com/challenge"; await visit();
    p = await passwordPicker(); assert.deepEqual(scope(p), ["password", undefined, true, null], "another origin"); p.value.disconnect();
    currentURL = tab.url; p = await passwordPicker(); assert.equal(p.request.usernameHint, undefined, "coming back does not restore it"); p.value.disconnect();
  }
});
test("same-origin navigation keeps the step-1 username; closing the tab and five minutes end it", async () => {
  reset(); await remember();
  chrome.tabs.onUpdated.emit(7, {status: "loading"}, {url: tab.url}); chrome.tabs.onUpdated.emit(7, {url: "https://example.com/pwd"}, {url: "https://example.com/pwd"});
  let p = await passwordPicker(); assert.equal(p.request.usernameHint, "person@example.com"); p.value.disconnect();
  chrome.tabs.onRemoved.emit(7); p = await passwordPicker(); assert.equal(p.request.usernameHint, undefined); p.value.disconnect();
  await remember(); await pause(); const real = Date.now, later = real() + 300001; Date.now = () => later;
  try { p = await passwordPicker(); assert.equal(p.request.usernameHint, undefined); p.value.disconnect(); } finally { Date.now = real; }
  reset();
});
test("only the tab's own top document can record a step-1 username, and only a valid one", async () => {
  for (const altered of [{frameId: 3}, {documentId: null}, {tab: {}}, {origin: "https://attacker.invalid"}, {origin: "http://example.com"}, {origin: undefined}]) {
    reset(); await remember("person@example.com", {...sender(), ...altered});
    const p = await passwordPicker(); assert.equal(p.request.usernameHint, undefined, JSON.stringify(altered)); p.value.disconnect();
  }
  for (const username of ["", " person", "a".repeat(257), null, {text: "x"}]) {
    reset(); await remember(username); const p = await passwordPicker(); assert.equal(p.request.usernameHint, undefined); p.value.disconnect();
  }
  // The submission has already replaced the document, on the same origin.
  reset(); const from = sender(); currentDocument = "after-submit"; await remember("person@example.com", from);
  const p = await passwordPicker(); assert.equal(p.request.usernameHint, "person@example.com"); p.value.disconnect();
});
test("a Vault pick and a typed submission on step 1 replace each other", async () => {
  reset(); await remember(); await pickStepOne();
  let p = await passwordPicker(); assert.deepEqual(scope(p), ["password", undefined, undefined, account.id], "the pick narrows"); p.value.disconnect();
  await remember(); nativePorts = [];
  const passive = message({action: "automatic-login"}); await pause();
  assert.deepEqual([nativePorts[0].messages[0].recentItemID, nativePorts[0].messages[0].usernameHint], [null, "person@example.com"], "the earlier pick's password does not follow");
  nativePorts[0].onMessage.emit({id: nativePorts[0].messages[0].id, status: "none"}); assert.deepEqual(await passive, {filled: false});
  p = await passwordPicker(); assert.deepEqual(scope(p), ["password", "person@example.com", undefined, null]); p.value.disconnect();
  // An ordinary recent account marks its row and hides nothing.
  reset(); await seedRecentAccount(); p = await passwordPicker(); assert.deepEqual(scope(p), ["password", undefined, true, account.id]); p.value.disconnect(); reset();
});
test("Show all lists every exact-host login on the same native request", async () => {
  for (const shown of [[account], []]) {
    reset(); await remember(); const p = await passwordPicker(); p.reply(shown, {totalCount: 2, narrowed: true}); await pause();
    assert.deepEqual([p.last().narrowed, p.last().totalCount, p.last().suggestions.length], [true, 2, shown.length]);
    p.showAll(); p.showAll(); await pause();
    assert.deepEqual(p.native.messages.slice(1), [{version: 1, id: p.request.id, url: tab.url, mode: "filter", choose: true, field: "password", showAll: true}]);
    p.value.onMessage.emit({action: "select", itemID: account.id}); await pause(); assert.equal(p.native.messages.length, 2, "the old rows are gone");
    p.reply([account, second], {totalCount: 2, narrowed: false}); await pause();
    assert.equal("narrowed" in p.last(), false); assert.equal("filterUpdate" in p.last(), false, "new rows settle in full");
    p.showAll(); await pause(); assert.equal(p.native.messages.length, 2);
    p.value.onMessage.emit({action: "select", itemID: second.id}); await pause(); assert.equal(p.native.messages[2].selectedItemID, second.id);
    assert.equal(nativePorts.length, 1); p.value.disconnect();
  }
  // A reconnect keeps showing all of them.
  reset(); await remember(); const p = await passwordPicker(); p.reply([], {totalCount: 2, narrowed: true}); await pause(); p.showAll(); await pause();
  p.value.onMessage.emit({action: "load"}); await pause(); assert.equal(nativePorts.at(-1).messages[0].showAll, true); p.value.disconnect();
});
test("Show all is refused on a covered picker and on a list that is not narrowed", async () => {
  reset(); await remember(); let p = await passwordPicker(); p.showAll(); p.reply([account], {totalCount: 1, narrowed: false}); await pause();
  p.showAll(); await pause(); assert.equal(p.native.messages.length, 1); p.value.disconnect();
  p = await passwordPicker(); p.reply([], {totalCount: 2, narrowed: true}); await pause();
  inlineVisible = false; p.showAll(); await pause(); assert.equal(p.native.messages.length, 1); assert.equal(p.value.messages.at(-1).status, "error"); reset(); p.value.disconnect();
  const q = await usernamePicker(); q.native.onMessage.emit({id: q.request.id, status: "suggestions", suggestions: [account], narrowed: true}); await pause();
  assert.equal("narrowed" in q.lists()[0], false); q.value.onMessage.emit({action: "show-all"}); await pause(); assert.equal(q.native.messages.length, 1); q.value.disconnect(); reset();
});
test("a late step-1 message expires five minutes after the submission", async () => {
  const real = Date.now, submitted = real(); let now = submitted; Date.now = () => now;
  const hint = async () => { const p = await passwordPicker(); p.value.disconnect(); return p.request.usernameHint; };
  try {
    reset(); now = submitted + 200000; await remember(undefined, undefined, submitted);
    now = submitted + 299999; assert.equal(await hint(), "person@example.com"); assert.equal(await hint(), "person@example.com");
    now = submitted + 300000; assert.equal(await hint(), undefined);
    // Delivered at the deadline: nothing is stored, and a pick stays.
    reset(); await pickStepOne(); now = submitted + 600000; await pickStepOne(); await remember(undefined, undefined, submitted + 300000);
    const p = await passwordPicker(); assert.deepEqual(scope(p), ["password", undefined, undefined, account.id]); p.value.disconnect();
    // A time from the future, or none, never extends it.
    reset(); now = submitted; await remember(undefined, undefined, submitted + 900000); now = submitted + 300000; assert.equal(await hint(), undefined);
    for (const time of [NaN, null, "now"]) { reset(); await remember(undefined, undefined, time); assert.equal(await hint(), undefined); }
  } finally { Date.now = real; reset(); }
});
test("a password picker that replaces an open username picker withdraws it, narrows, and can show all", async () => {
  const old = await usernamePicker("pub"); old.reply([account, second], 2); await pause();
  await old.invalidate(undefined, 1); await remember("public");
  const p = await passwordPicker(); assert.equal(old.native.disconnected, true); assert.equal(old.value.disconnected, true);
  assert.deepEqual(scope(p), ["password", "public", undefined, null]); assert.equal("query" in p.request, false);
  p.reply([account], {totalCount: 2, narrowed: true}); await pause(); assert.equal(p.last().narrowed, true);
  p.showAll(); await pause(); p.reply([account, second], {totalCount: 2, narrowed: false}); await pause();
  assert.deepEqual(p.last().suggestions.map(item => item.id), [account.id, second.id]); p.value.disconnect(); reset();
});

// The automatic password step (security-review/71). `reply` answers the passive native request.
async function automaticPassword(reply, during = () => {}) {
  const feedback = [], original = chrome.tabs.sendMessage;
  chrome.tabs.sendMessage = async (id, msg, target) => { if (msg.action === "show-feedback") feedback.push(msg.message); return original(id, msg, target); };
  try {
    nativePorts = []; const result = message({action: "automatic-login"}); await pause();
    const request = nativePorts[0]?.messages[0];
    if (request) { await during(); if (reply === null) nativePorts[0].disconnect(); else nativePorts[0].onMessage.emit({id: request.id, itemID: account.id, ...reply}); }
    return {request, reply: await result, feedback};
  } finally { chrome.tabs.sendMessage = original; }
}
const released = (username = "person@example.com") => ({status: "ok", credential: {mode: "login", username, password: "fixture"}});
test("a refused automatic password is quiet and leaves the narrowed picker", async () => {
  for (const reply of [{status: "locked"}, {status: "none"}, {status: "cancelled", message: "The selected login no longer matches this website."}, null, released("other@example.com"), {...released(), credential: {mode: "login", password: "fixture"}}]) {
    reset(); await remember(); const outcome = await automaticPassword(reply);
    assert.deepEqual(outcome.reply, {filled: false}); assert.deepEqual(outcome.feedback, []); assert.equal(fillResults.length, 0);
    assert.equal(outcome.request.allowUnlock, false); assert.equal(outcome.request.mode, "automatic-login");
    const p = await passwordPicker(); assert.deepEqual(scope(p), ["password", "person@example.com", undefined, null]);
    assert.equal(p.value.messages.some(m => m.status === "error"), false); p.value.disconnect();
  }
  reset(); await pickStepOne(); fillResults = [];
  let outcome = await automaticPassword({...released(), itemID: second.id}); assert.deepEqual(outcome.reply, {filled: false}); assert.equal(fillResults.length, 0, "another item than the pick");
  // The page shows another account, or none.
  reset(); await remember(); fillOutcome = {error: "This page is for a different account. Choose a login."};
  outcome = await automaticPassword(released()); assert.deepEqual(outcome.reply, {filled: false}); assert.deepEqual(outcome.feedback, []);
  const p = await passwordPicker(); assert.equal(p.request.usernameHint, "person@example.com"); p.value.disconnect(); reset();
});
test("a first step that changes while Vault answers gets no password", async () => {
  for (const change of [() => remember("second@example.com"), () => chrome.tabs.onUpdated.emit(7, {url: "https://id.example.com/"}, {url: "https://id.example.com/"})]) {
    reset(); await remember(); const outcome = await automaticPassword(released(), change);
    assert.deepEqual(outcome.reply, {filled: false}); assert.equal(fillResults.length, 0);
  }
  reset();
});
test("a password the page has received is never sent twice, whatever the page reports", async () => {
  for (const typed of [true, false]) for (const failure of ["reported", "lost", "silent"]) {
    reset(); if (typed) await remember(); else await pickStepOne();
    const original = chrome.scripting.executeScript;
    fillOutcome = {error: "The form changed while filling. Check the fields before continuing.", delivered: true};
    if (failure === "lost") chrome.scripting.executeScript = async options => { if (options.args?.[0] === "login") throw new Error("The frame was removed."); return original(options); };
    if (failure === "silent") fillOutcome = null;
    const outcome = await automaticPassword(released()).finally(() => { chrome.scripting.executeScript = original; });
    assert.deepEqual(outcome.reply, {filled: false}); assert.equal(outcome.feedback.length, failure === "reported" ? 1 : 0);
    currentDocument = "after-wrong-password"; assert.equal((await automaticPassword(released())).request, undefined, `${typed} ${failure}`);
  }
  reset();
});
