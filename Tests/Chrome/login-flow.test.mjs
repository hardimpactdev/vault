import test from "node:test";
import assert from "node:assert/strict";
const event = () => ({listeners: [], addListener(fn) {this.listeners.push(fn);}, emit(...args) {return this.listeners.map(fn => fn(...args));}});
const pause = () => new Promise(resolve => setTimeout(resolve, 3));
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
const itemID = "00000000-0000-0000-0000-000000000001";
let stage = "username", documentID = "username", sameDocument = false, destinationOrigin = "https://example.com";
let nativeReply = null, rejectPassword = false, skipPassword = false, transitionOnInput = false;
let values = {}, steps = [], requests = [], earlyRequests = [], failures = [];
const url = () => `${stage === "username" ? "https://example.com" : destinationOrigin}/${stage}`;
const tab = () => ({id: 7, active: true, url: url()});
function message(action, extra = {}) {
  return new Promise(resolve => {
    const results = chrome.runtime.onMessage.emit({action, ...extra}, {tab: tab(), frameId: 0, documentId: documentID, url: sameDocument ? "https://example.com/username" : url(), origin: new URL(url()).origin}, resolve);
    if (!results.includes(true)) resolve();
  });
}
globalThis.chrome = {
  runtime: {onInstalled: event(), onMessage: event(), onConnect: event(), getURL: p => `chrome-extension://fixture/${p}`,
    connectNative() {
      const port = {onMessage:event(),onDisconnect:event(),disconnect(){},postMessage(request){
        requests.push(request);
        if (request.mode === "card") {
          queueMicrotask(() => port.onMessage.emit({id: request.id, status: "cancelled"}));
          return;
        }
        if (nativeReply && request.mode === "automatic-login") { queueMicrotask(() => port.onMessage.emit({id: request.id, ...nativeReply})); return; }
        queueMicrotask(() => port.onMessage.emit({id:request.id,status:"ok",itemID,credential: request.mode.endsWith("code")
          ? {mode:"code",code:"123456",expiresAt:Date.now()+30000} : {mode:"login",username:"public",password:"fixture"}}));
      }};return port;
    }},
  storage: {session: {async get(key){await pause();return {[key]:values[key]};},async set(input){await pause();Object.assign(values,input);},async remove(key){await pause();delete values[key];}}},
  action: {onClicked:event(),setBadgeText(){},setTitle(){},setPopup(){}},
  contextMenus:{onClicked:event()},commands:{onCommand:event()},
  permissions:{onAdded:event(),onRemoved:event(),async contains(){return true;}},
  tabs:{onRemoved:event(),onUpdated:event(),onActivated:event(),async get(){return tab();},async query(){return [];},
    async sendMessage(id, msg, target){
      if(msg.action!=="inspect-code")return;
      try {assert.deepEqual(target,{frameId:0});}catch(error){failures.push(error);}
      await message(stage === "code" ? "automatic-code" : "automatic-login");
    }},
  scripting:{async getRegisteredContentScripts(){return [{id:"vault-inline"}];},async executeScript(options){
    if(options.target.documentIds) assert.equal(options.target.documentIds[0],documentID);
    if (options.files) return [];
    if (options.func.name!=="pageFields")return [{documentId:documentID,result:options.args[0]===url()}];
    const [operation,expected,,flags] = options.args;
    assert.equal(expected,url());
    if(operation.startsWith("inspect"))return [{documentId:documentID,result:{mode:stage === "code" ? "code" : "login"}}];
    if(operation === "submit-login") {
      assert.equal(values["vault-recent:7"]?.itemID,itemID,"recent reference must finish storage before navigation");
      assert.equal(values["vault-login-next:7"]?.itemID,stage === "username" ? itemID : undefined);
      steps.push(`submit ${stage}`);
      if (stage === "code") return [{documentId:documentID,result:{submitted:true}}];
      const original = documentID;
      stage=stage === "username" && !skipPassword ? "password" : "code";
      if(!sameDocument)documentID=stage;
      // Model the new content script running while submit's worker is still busy.
      earlyRequests.push(message(stage === "code" ? "automatic-code" : "automatic-login"));
      await pause();
      return [{documentId:original,result:{submitted:true}}];
    }
    if (stage === "password" && rejectPassword) return [{documentId: documentID, result: {error: "The field changed."}}];
    steps.push(`fill ${stage}`);
    if(stage === "password")assert.equal(flags.automaticPassword,true);
    if (stage === "password" && transitionOnInput) {
      stage = "code";
      return [{documentId: documentID, result: {filled: true, loginStage: "password", transitioned: true, canSubmit: false}}];
    }
    return [{documentId:documentID,result:operation === "code" ? {filled:true,canSubmit:true} : {filled:true,loginStage:stage,canSubmit:true}}];
  }}
};
await import("../../ChromeExtension/background.js");
async function settle(predicate) {
  for(let i=0;i<200 && !predicate();i++)await pause();
  assert.ok(predicate(),`flow did not settle: ${steps.join(", ")}`);
  await Promise.all(earlyRequests);await pause();
  if(failures.length)throw failures[0];
}
async function reset(spa=false,origin="https://example.com") {
  chrome.tabs.onRemoved.emit(7);await pause();await pause();
  values={};steps=[];requests=[];earlyRequests=[];failures=[];stage="username";documentID="username";
  nativeReply=null; rejectPassword=false; skipPassword=false; transitionOnInput=false; sameDocument=spa;destinationOrigin=origin;
}
for(const spa of [false,true])test(`selected username continues password and OTP across ${spa ? "SPA" : "document"} navigation`,async()=>{
  await reset(spa);chrome.action.onClicked.emit(tab());
  await settle(()=>steps.length===6);
  assert.deepEqual(steps,["fill username","submit username","fill password","submit password","fill code","submit code"]);
  assert.deepEqual(requests.map(r=>r.mode),["login","automatic-login","automatic-code"]);
  for(const r of requests.slice(1)){assert.equal(r.recentItemID,itemID);assert.equal(r.allowUnlock,false);}
  assert.equal(values["vault-login-next:7"],undefined);
  // An ordinary recent-account hint must not fill another password screen.
  stage="password";documentID="unrelated-password";
  await message("automatic-login");assert.equal(requests.length,3);
  assert.equal(JSON.stringify(values).includes("fixture"),false);
});
test("a password input unmount carries the chosen account to the SPA code step", async () => {
  await reset(true);
  transitionOnInput = true;
  chrome.action.onClicked.emit(tab());
  await settle(() => steps.length === 5);
  assert.deepEqual(steps, ["fill username", "submit username", "fill password", "fill code", "submit code"]);
  assert.equal(requests.at(-1).recentItemID, itemID);
  assert.equal(requests.at(-1).mode, "automatic-code");
});

test("username continuation cannot cross origins",async()=>{
  await reset(false,"https://other.example.com");chrome.action.onClicked.emit(tab());
  await settle(()=>steps.length===2 && stage === "password");
  await message("automatic-login");
  assert.deepEqual(steps,["fill username","submit username"]);
  assert.equal(requests.length,1);
});

test("failed password continuation retains the choice until a successful retry", async () => {
  await reset(true); rejectPassword = true; chrome.action.onClicked.emit(tab());
  await settle(() => steps.length === 2 && requests.length === 2);
  assert.equal(values["vault-login-next:7"]?.itemID, itemID);
  assert.equal(values["vault-login-attempt:7"], undefined);
  rejectPassword = false;
  await message("automatic-login");
  await settle(() => steps.length === 6);
  assert.equal(requests.filter(r => r.mode === "automatic-login").length, 2);
  assert.equal(values["vault-login-next:7"], undefined);
});

test("an emailed-code step after identifier choice never auto-fills TOTP", async () => {
  await reset(true); skipPassword = true; chrome.action.onClicked.emit(tab());
  await settle(() => steps.length === 2 && stage === "code");
  await message("automatic-code");
  assert.deepEqual(steps, ["fill username", "submit username"]);
  assert.equal(requests.length, 1);
});

test("native context-menu card requests disclose the canonical recipient and port", async () => {
  for (const [origin, recipient] of [["https://PAY.example:8443", "pay.example:8443"], ["https://pay.example:443", "pay.example"]]) {
    await reset(false, origin);
    stage = "payment";
    chrome.contextMenus.onClicked.emit({menuItemId: "card", frameId: 0}, tab());
    await settle(() => requests.length === 1);
    assert.equal(requests[0].mode, "card");
    assert.equal(requests[0].url, "https://" + recipient);
    assert.equal(requests[0].recentItemID, null);
  }
});

// The user typed and submitted step 1; the page is now on its password step.
async function typedStepOne(spa = false, username = " Public ") {
  await reset(spa);
  await message("remember-step1-username", {username: username.trim(), time: Date.now()});
  stage = "password"; if (!spa) documentID = "password";
}
for (const spa of [false, true]) test(`a typed username continues password and OTP across ${spa ? "SPA" : "document"} navigation, once`, async () => {
  await typedStepOne(spa, "Public");
  assert.deepEqual(await message("automatic-login"), {filled: true}); await settle(() => steps.length === 4);
  assert.deepEqual(steps, ["fill password", "submit password", "fill code", "submit code"]);
  assert.deepEqual(requests.map(r => [r.mode, r.recentItemID, r.usernameHint, r.allowUnlock]),
    [["automatic-login", null, "Public", false], ["automatic-code", itemID, undefined, false]]);
  assert.equal(values["vault-login-next:7"], undefined); assert.equal(values["vault-step1:7"], undefined);
  assert.equal(JSON.stringify(values).includes("fixture"), false);
});
test("a wrong password is never sent again: not after a reload, not after a redraw", async () => {
  for (const typed of [true, false]) for (const reload of [true, false]) {
    if (typed) { await typedStepOne(true); await message("automatic-login"); }
    else { await reset(true); chrome.action.onClicked.emit(tab()); }
    await settle(() => steps.includes("submit password")); await pause();
    const sent = () => requests.filter(r => r.mode === "automatic-login").length; assert.equal(sent(), 1);
    stage = "password"; if (reload) documentID = "password-again";
    for (let i = 0; i < 3; i++) assert.deepEqual(await message("automatic-login"), {});
    assert.equal(sent(), 1, `${typed} ${reload}`);
    // A new first step by the user may continue once more, also in the same document.
    await message("remember-step1-username", {username: "public", time: Date.now()});
    assert.deepEqual(await message("automatic-login"), {filled: true}); await settle(() => sent() === 2);
  }
});
test("locked, missing and ambiguous logins fill nothing and keep the first step for the picker", async () => {
  for (const status of ["locked", "none"]) {
    await typedStepOne(); nativeReply = {status};
    assert.deepEqual(await message("automatic-login"), {filled: false});
    assert.deepEqual(steps, []); assert.equal(values["vault-step1:7"].username, "Public"); assert.equal(values["vault-login-attempt:7"], undefined);
  }
});
test("a typed username is not a login for the code step, and expires after five minutes", async () => {
  await typedStepOne(); stage = "code"; assert.deepEqual(await message("automatic-code"), {}); assert.equal(requests.length, 0);
  await typedStepOne(); const real = Date.now, later = real() + 300000; Date.now = () => later;
  try { assert.deepEqual(await message("automatic-login"), {}); assert.equal(requests.length, 0); } finally { Date.now = real; }
});
