import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
const event = () => ({listeners: [], addListener(fn) {this.listeners.push(fn);}, emit(...args) {return this.listeners.map(fn=>fn(...args));}});
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const pause = () => new Promise(resolve => setTimeout(resolve, 8));
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
let enabled = false, registered = [], injected = [], popup;
globalThis.chrome = {
  runtime: {onInstalled:event(),onMessage:event(),onConnect:event(),getURL:p=>`chrome-extension://test/${p}`},
  action:{onClicked:event(),setBadgeText(){},setTitle(){},setPopup(value){popup=value.popup;}},
  contextMenus:{onClicked:event()},commands:{onCommand:event()},
  permissions:{onAdded:event(),onRemoved:event(),async contains(){return enabled;}},
  tabs:{onRemoved:event(),onUpdated:event(),onActivated:event(),async query(){return [{id:7,active:true},{id:8,active:false}];},
    async get(id){return {id,active:id===7,url:"https://example.com/login"};}},
  scripting:{async getRegisteredContentScripts({ids}){return registered.filter(s=>ids.includes(s.id));},async registerContentScripts(values){registered.push(...values);},
    async updateContentScripts(values){for(const value of values) Object.assign(registered.find(s=>s.id===value.id),value);},
    async unregisterContentScripts({ids}){registered=registered.filter(s=>!ids.includes(s.id));},async executeScript(options){injected.push(options);return [];}},
};
await import("../../ChromeExtension/background.js");
test("permission setup is discoverable and granting activates already-open page without a reload", async () => {
  await pause(); assert.equal(popup,"inline-setup.html"); assert.equal(injected.length,0);
  enabled=true; chrome.permissions.onAdded.emit(); await pause();
  assert.equal(popup,""); assert.equal(registered[0].id,"vault-inline");
  assert.deepEqual(injected[0],{target:{tabId:7,frameIds:[0]},files:["detector.js","form-policy.js","auto-submit.js","inline.js"]});
  assert.deepEqual(registered[0].js,injected[0].files);
  registered[0].js=["detector.js","inline.js"]; // Registered by an earlier version.
  chrome.permissions.onAdded.emit(); await pause(); assert.deepEqual(registered[0].js,injected[0].files);
  const capture = registered.find(script => script.id === "vault-browser-content");
  assert.deepEqual(capture.js, ["form-policy.js", "browser-content.js"]);
  assert.equal(capture.runAt, "document_start");
  assert.deepEqual(injected.find(script => script.files?.includes("browser-content.js")).files, capture.js);
  capture.js = ["detector.js", "browser-content.js"]; // Old persistent document_start registration.
  chrome.permissions.onAdded.emit(); await pause();
  assert.deepEqual(capture.js, ["form-policy.js", "browser-content.js"]);
  assert.equal(registered.filter(script => script.id === capture.id).length, 1);
  enabled=false; chrome.permissions.onRemoved.emit(); await pause();
  assert.equal(popup,"inline-setup.html"); assert.equal(registered.length,0);
});
test("content reinjection reuses a live version and tears down stale versions", async () => {
  const source=await fs.readFile(new URL("../../ChromeExtension/inline.js",import.meta.url),"utf8");
  let version="one", observers=0, disconnected=0;
  const listenerSet=new Set();
  const context={location:{protocol:"https:"},window:{}, document:{documentElement:{},activeElement:null,querySelectorAll(){return [];},
    addEventListener(name,fn){listenerSet.add(fn);},removeEventListener(name,fn){listenerSet.delete(fn);}},
    chrome:{runtime:{id:"test",getManifest(){return {version};},onMessage:{addListener(fn){listenerSet.add(fn);},removeListener(fn){listenerSet.delete(fn);}}}},
    HTMLInputElement:class{},MutationObserver:class{constructor(){observers++;}observe(){}disconnect(){disconnected++;}},
    addEventListener(){},removeEventListener(){},setTimeout,clearTimeout,setInterval,clearInterval};
  context.window.top=context.window;
  vm.createContext(context); vm.runInContext(detectorSource + "\n" + source,context); assert.equal(observers,1); assert.equal(listenerSet.size,8);
  vm.runInContext(detectorSource + "\n" + source,context); assert.equal(observers,1);
  version="two"; vm.runInContext(detectorSource + "\n" + source,context); assert.equal(observers,2); assert.equal(disconnected,1); assert.equal(listenerSet.size,8);
  context.__vaultInline.isLive=()=>false; vm.runInContext(detectorSource + "\n" + source,context); assert.equal(observers,3); assert.equal(disconnected,2);
  context.__vaultInline.dispose(); assert.equal(listenerSet.size,0);
});
