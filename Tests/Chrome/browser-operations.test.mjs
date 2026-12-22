import test from 'node:test';
import assert from 'node:assert/strict';
const event = () => ({listeners: [], addListener(fn) {this.listeners.push(fn);}, emit(...args) {return this.listeners.map(fn => fn(...args));}});
const tick = () => new Promise(resolve => setTimeout(resolve, 10));
globalThis.crypto ??= (await import('node:crypto')).webcrypto;
let currentURL = 'https://example.com/login', currentDocument = 'one', active = true, ports = [], storageWrites = [];
const tab = () => ({id: 7, active, url: currentURL});
const sender = () => ({tab: tab(), frameId: 0, documentId: currentDocument, url: currentURL, origin: new URL(currentURL).origin});
globalThis.chrome = {
 runtime: {onInstalled:event(), onMessage:event(), onConnect:event(), getURL:p=>`chrome-extension://test/${p}`,
 connectNative() { const port = {onMessage:event(),onDisconnect:event(),messages:[],disconnected:false,
 postMessage(m){this.messages.push(m);},disconnect(){if(!this.disconnected){this.disconnected=true;this.onDisconnect.emit();}}}; ports.push(port);return port;}},
 action:{onClicked:event(),setBadgeText(){},setTitle(){},setPopup(){}},
 contextMenus:{onClicked:event()},commands:{onCommand:event()},
 permissions:{onAdded:event(),onRemoved:event(),async contains(){return true;}},
 storage:{session:{async get(){return {};},async set(v){storageWrites.push(v);},async remove(){}}},
 tabs:{onRemoved:event(),onUpdated:event(),onActivated:event(),async get(){return tab();},async sendMessage(){}},
 scripting:{async getRegisteredContentScripts(){return [];},async registerContentScripts(){},async executeScript(o){
 if(o.target.documentIds?.[0] !== currentDocument) throw Error('document gone');
 return [{documentId:currentDocument,result:o.args[0]===currentURL}];}}
};
await import('../../ChromeExtension/background.js');await tick();
function reset(){chrome.tabs.onRemoved.emit(7);currentURL='https://example.com/login';currentDocument='one';active=true;ports=[];storageWrites=[];}
function message(value,from=sender()){return new Promise(resolve=>{if(!chrome.runtime.onMessage.emit(value,from,resolve).includes(true))resolve();});}
const request=()=>({action:'passkey',method:'create',requestID:crypto.randomUUID(),options:'{"publicKey":{}}'});
test('native passkey response survives normal EOF and remains tied to exact document',async()=>{
 reset();const pending=message(request());await tick();const p=ports[0];assert.equal(p.messages[0].mode,'passkey-create');
 p.onMessage.emit({id:p.messages[0].id,status:'ok',passkey:'public-fixture'});p.disconnect();
 assert.deepEqual(await pending,{status:'ok',passkey:'public-fixture'});
});
test('passkeys reject forged origins, subframes, missing document, and oversized input',async()=>{
 for(const change of [{origin:'https://evil.invalid'},{frameId:2},{documentId:undefined}]){
 reset();assert.equal((await message(request(),{...sender(),...change})).status,'cancelled');assert.equal(ports.length,0);}
 reset();assert.equal((await message({...request(),options:'x'.repeat(12001)})).status,'cancelled');assert.equal(ports.length,0);
});
test('passkey result is discarded after navigation, document replacement, or focus change',async()=>{
 for(const change of ['url','document','focus']){reset();const pending=message(request());await tick();const p=ports[0];
 if(change==='url')currentURL='https://example.com/other';if(change==='document')currentDocument='two';if(change==='focus')active=false;
 p.onMessage.emit({id:p.messages[0].id,status:'ok',passkey:'public-fixture'});
 assert.equal((await pending).status,'cancelled');assert.ok(p.disconnected);}
});
test('cancellation must match the Chrome document and request; duplicate native operations are refused',async()=>{
 reset();const req=request(),pending=message(req);await tick();const p=ports[0];
 assert.equal((await message(request())).status,'cancelled');assert.equal(ports.length,1);
 await message({action:'cancel-passkey',requestID:req.requestID},{...sender(),documentId:'forged'});assert.equal(p.disconnected,false);
 await message({action:'cancel-passkey',requestID:req.requestID});assert.equal((await pending).status,'cancelled');assert.equal(p.disconnected,true);
});
test('save confirmation survives form navigation without persisting the submitted password',async()=>{
 reset();const pending=message({action:'save-password',username:'public',password:'public-fixture'});await tick();const p=ports[0];
 assert.equal(p.messages[0].mode,'save-password');assert.deepEqual(p.messages[0].save,{username:'public',password:'public-fixture'});
 currentURL='https://example.com/welcome';currentDocument='two';chrome.tabs.onUpdated.emit(7,{status:'loading'});
 assert.equal(p.disconnected,false);p.onMessage.emit({id:p.messages[0].id,status:'saved'});
 assert.deepEqual(await pending,{status:'saved'});assert.deepEqual(storageWrites,[]);
});
test('closing the tab cancels password-save confirmation',async()=>{
 reset();const pending=message({action:'save-password',username:'public',password:'public-fixture'});await tick();chrome.tabs.onRemoved.emit(7);
 assert.equal((await pending).status,'cancelled');assert.equal(ports[0].disconnected,true);
});

test('a pending password save does not reserve the next document’s passkey slot', async () => {
  reset();
  const save = message({action: 'save-password', username: 'public', password: 'public-fixture'});
  await tick();
  currentURL = 'https://example.com/passkey'; currentDocument = 'two';
  chrome.tabs.onUpdated.emit(7, {status: 'loading'});
  const creation = message(request());
  await tick();
  assert.equal(ports[1].messages[0].mode, 'passkey-create');
  assert.equal(ports[0].disconnected, false);
  chrome.tabs.onRemoved.emit(7);
  await Promise.all([save, creation]);
});

test('abort before content validation settles never opens a native port', async () => {
  reset();
  const req = request(), pending = message(req);
  await message({action: 'cancel-passkey', requestID: req.requestID});
  assert.equal((await pending).status, 'cancelled');
  await tick();
  assert.equal(ports.length, 0);
});
