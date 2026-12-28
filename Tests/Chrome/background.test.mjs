import test from "node:test";
import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";

const pause = () => new Promise(resolve => setTimeout(resolve, 15));
let scripts, installed, clicked, mode, navigated, active, responseID, target, calls, nativeRequests, badge;
const tab = {id: 7, windowId: 2, active: true, url: "https://example.com/login"};
function reset() { scripts = []; mode = "login"; navigated = false; active = true; responseID = true; target = null; calls = 0; nativeRequests = []; badge = null; }
reset();
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
globalThis.chrome = {
  runtime: {onInstalled:{addListener(fn){installed=fn;}}, onMessage:{addListener(){}}, getURL:p=>`chrome-extension://test/${p}`,
    connectNative() {
      let callback;
      return {onMessage:{addListener(fn){callback=fn;}}, onDisconnect:{addListener(){}}, disconnect(){},
        postMessage(request) { nativeRequests.push(request); queueMicrotask(() => callback({id:responseID?request.id:"wrong",status:"ok",
          itemID:"00000000-0000-0000-0000-000000000001",credential:{mode:request.mode,password:"public-fixture",code:"123456",expiresAt:Date.now()+30000}})); }};
    }},
  action: {onClicked:{addListener(fn){clicked=fn;}}, setBadgeText(v){badge=v.text;},setTitle(){},setPopup(){}},
  contextMenus:{removeAll(fn){fn();},create(){},onClicked:{addListener(){}}},commands:{onCommand:{addListener(){}}},
  tabs:{async query(){return [tab];},onRemoved:{addListener(){}},async get(){return {...tab,active,url:navigated?"https://attacker.invalid/":tab.url};}},
  scripting:{async executeScript(options){ scripts.push(options); if(options.files)return []; calls++; if(calls===1)return [{documentId:"original-document",result:{mode}}];
    target=options.target;return [{result:{filled:true}}];}},
};
await import("../../ChromeExtension/background.js");
test("response targets original Chrome document, not a new document in same tab", async () => {
  reset(); clicked(tab); await pause();
  assert.deepEqual(target,{tabId:7,documentIds:["original-document"]});
  assert.equal(badge,"");
});
test("navigation and inactive tab discard a credential before injection", async () => {
  for(const state of ["navigation","inactive"]){reset();navigated=state==="navigation";active=state!=="inactive";
    clicked(tab);await pause();assert.equal(calls,1);assert.equal(target,null);assert.equal(badge,"");}
});
test("wrong response ID cannot release credentials", async () => {
  reset();responseID=false;clicked(tab);await pause();assert.equal(target,null);assert.equal(badge,"");
});
test("OTP hint is bound to tab and exact origin", async () => {
  reset();clicked(tab);await pause();
  reset();mode="code";clicked(tab);await pause();assert.equal(nativeRequests[0].recentItemID,"00000000-0000-0000-0000-000000000001");
  reset();mode="code";clicked({...tab,url:"https://other.example.com/login"});await pause();assert.equal(nativeRequests[0].recentItemID,null);
  reset();mode="code";clicked({...tab,id:8});await pause();assert.equal(nativeRequests[0].recentItemID,null);
});


test("extension update clears old per-tab error presentation", async () => {
  reset(); responseID = false; clicked(tab); await pause(); assert.equal(badge, "");
  installed({reason: "update"}); await pause(); assert.equal(badge, "");
});

test("Chrome injects the shared modules on each target before the serialized entry point", async () => {
  reset(); clicked(tab); await pause();
  const read = file => fs.readFileSync(new URL("../../ChromeExtension/" + file, import.meta.url), "utf8");
  const imports = Array.from(read("fields.js").matchAll(/^import "\.\/(.+)";$/gm), match => match[1]);
  assert.equal(scripts.length, 4);
  const listeners = [];
  class Input {
    type = "password"; isConnected = true;
    getClientRects() { return [{}]; }
    get value() { return this.stored ?? ""; }
    set value(value) { this.stored = value; }
    dispatchEvent() {}
  }
  const input = new Input();
  const page = vm.createContext({URL, Event, crypto, HTMLInputElement: Input, location: new URL(tab.url),
    window: {addEventListener(type, fn, capture) { if (type === "submit" && capture) listeners.push(fn); }},
    document: {querySelectorAll: selector => selector === "input" ? [input] : []},
    getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1"}), setTimeout, clearTimeout});
  page.window.top = page.window;
  const install = files => files.forEach(file => vm.runInContext(read(file), page, {filename: file}));
  for (const i of [0, 2]) {
    const {files, target} = scripts[i], call = scripts[i + 1];
    assert.deepEqual(files, imports);
    assert.deepEqual(target, call.target);
    install(files);
    const result = vm.runInContext("(" + call.func.toString() + ")", page)(...call.args);
    if (i === 0) assert.equal(result.mode, "login");
    else assert.equal(result.filled, true);
  }
  install(imports);
  assert.equal(listeners.length, 1);
  const event = {target: {action: tab.url, elements: [{value: input.value}]}, preventDefault() { this.blocked = true; }};
  listeners[0](event);
  assert.equal(event.blocked, true);
  assert.equal(input.value, "public-fixture");
});

test("a toolbar fill never carries the right to replace typed text", async () => {
  reset(); clicked(tab); await pause();
  const fill = scripts.find(script => script.args?.[0] === "login");
  assert.equal(fill.args[3].automaticPassword, false);
  assert.equal("replaceUsernameToken" in fill.args[3], false);
});

test("a toolbar fill is not a password picker: it carries no step 1", async () => {
  reset(); clicked(tab); await pause();
  for (const key of ["field", "usernameHint", "showAll"]) assert.equal(key in nativeRequests[0], false, key);
});
