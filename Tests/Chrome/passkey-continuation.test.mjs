import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {pageFields} from '../../ChromeExtension/fields.js';
import {recentAccounts} from '../../ChromeExtension/recent-account.js';
import {step1Expired, step1Usernames, validStep1Username} from '../../ChromeExtension/step1-username.js';
import {bounded, diagnostics} from '../../ChromeExtension/diagnostics.js';
const sources = await Promise.all(['background.js','browser-content.js','passkeys-main.js','picker.js'].map(p=>fs.readFile(new URL(`../../ChromeExtension/${p}`,import.meta.url),'utf8')));
const event=()=>({listeners:[],addListener(f){this.listeners.push(f);},removeListener(f){this.listeners=this.listeners.filter(x=>x!==f);},emit(...a){return this.listeners.map(f=>f(...a));}});
const settle=async()=>{for(let i=0;i<12;i++)await new Promise(r=>setImmediate(r));};
const result={id:'AQ',rawId:'AQ',response:{clientDataJSON:'e30',authenticatorData:'AQ',signature:'AQ',userHandle:'AQ'}};
async function fixture({locked=false,match=true,unavailable=false,bridge=true,deferResponses=false}={}) {
 const timers=new Map(), native=[],browser=[], messages=event(), runtimeMessages=event(), gestures={}, hosts=[];
 let timerID=0,currentDocument='one',active=true,now=100,holdValidation=false,inlineVisible=true,focused=true,minimized=false,zoom=1;const validations=[];
 const setTimeout=(fn,delay)=>{const id=++timerID;timers.set(id,{fn,delay});return id;};
 const clearTimeout=id=>timers.delete(id);
 const url='https://example.com/login',tab=()=>({id:7,windowId:4,active,url});
 const sender=()=>({tab:tab(),frameId:0,documentId:currentDocument,url,origin:'https://example.com'});
 const posted=[];const window={postMessage(data){posted.push(data);queueMicrotask(()=>messages.emit({source:window,origin:'https://example.com',data}));}};window.top=window;
 function port(){return {messages:[],onMessage:event(),onDisconnect:event(),disconnected:false,
  postMessage(m){this.messages.push(m);},disconnect(){if(!this.disconnected){this.disconnected=true;this.onDisconnect.emit();}}};}
 function replyList(p){const m=p.messages[0]; if(p.disconnected)return;
  p.onMessage.emit({id:m.id,status:locked?'locked':'suggestions',...(locked?{}:{suggestions:match?[{id:'00000000-0000-0000-0000-000000000002',name:'Public key',username:'public'}]:[]})});}
 const chrome={runtime:{onInstalled:event(),onMessage:event(),onConnect:event(),getURL:p=>`chrome-extension://test/${p}`,
  connectNative(){const p=port(),post=p.postMessage;p.postMessage=m=>{post.call(p,m);queueMicrotask(()=>{
   if(unavailable){p.disconnect();return;}if(m.mode==='passkey-list'&&!deferResponses)replyList(p);
  });};native.push(p);return p;}},
  action:{onClicked:event(),setBadgeText(){},setTitle(){},setPopup(){}},contextMenus:{onClicked:event()},commands:{onCommand:event()},
  permissions:{onAdded:event(),onRemoved:event(),async contains(){return true;}},storage:{session:{async get(){return {};},async set(){},async remove(){}}},
  windows:{onFocusChanged:event(),onBoundsChanged:event(),async get(){return {id:4,left:100,top:50,width:1000,height:800,focused,state:minimized?'minimized':'normal'};}},
  tabs:{onRemoved:event(),onUpdated:event(),onActivated:event(),onZoomChange:event(),async getZoom(){return zoom;},async query(){return [];},async get(){return tab();},
   async sendMessage(_id,m,options){if(options.documentId===currentDocument){if(m.action==='verify-inline')return {visible:inlineVisible};runtimeMessages.emit(m);}}},
  scripting:{async getRegisteredContentScripts(){return [];},async registerContentScripts(){},async executeScript(o){
   if(o.target.documentIds?.[0]!==currentDocument)throw Error('document gone');
   if(o.files)return [];
   if(o.func===pageFields)return [{documentId:currentDocument,result:{}}];
   if(o.func?.toString().includes('window.outerHeight')){
    if(holdValidation)return new Promise(resolve=>validations.push(()=>resolve([{documentId:currentDocument,result:{inset:88}}])));
    const viewport={outerHeight:800,innerHeight:712/zoom};viewport.top=viewport;
    const measured=vm.runInNewContext('('+o.func.toString()+')(...args)',{window:viewport,location:{href:url},args:o.args});
    return [{documentId:currentDocument,result:measured}];
   }
   if(holdValidation)return new Promise(resolve=>validations.push(()=>resolve([{documentId:currentDocument,result:true}])));return [{documentId:currentDocument,result:o.args[0]===url}];}}};
 const common={URL,Date,crypto:webcrypto,console:{warn(){},error:console.error},setTimeout,clearTimeout};
 vm.runInNewContext(sources[0].replace(/^import .*;\n/gm,''),{...common,chrome,pageFields,recentAccounts,step1Expired,step1Usernames,validStep1Username,bounded,diagnostics});
 const shared={...common,window,location:{protocol:'https:',origin:'https://example.com',href:url},
  addEventListener(n,f){if(n==='message')messages.addListener(f);},removeEventListener(n,f){if(n==='message')messages.removeListener(f);},performance:{now:()=>now}};
 const page={...shared,isSecureContext:true,ArrayBuffer,Uint8Array,DOMException,AbortController,AbortSignal,btoa,atob,
  PublicKeyCredential:class{},AuthenticatorAssertionResponse:class{},AuthenticatorAttestationResponse:class{},
  navigator:{credentials:Object.fromEntries(['get','create'].map(method=>[method,o=>new Promise((resolve,reject)=>{
   const call={method,options:o,resolve,reject};browser.push(call);o.signal?.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')),{once:true});
  })]))}};
 vm.runInNewContext(sources[2],page);
 const sent=[];const send=(m,from=sender())=>{sent.push(m);return new Promise(resolve=>{if(!chrome.runtime.onMessage.emit(m,from,resolve).includes(true))resolve({});});};
 if(bridge)vm.runInNewContext(sources[1],{...shared,chrome:{runtime:{getManifest:()=>({version:'test'}),onMessage:runtimeMessages,getURL:chrome.runtime.getURL,sendMessage:send}},
  document:{visibilityState:'visible',addEventListener(n,f){gestures[n]=f;},removeEventListener(){},
   documentElement:{append(h){hosts.push(h);}},createElement(kind){return {kind,style:{setProperty(){}},contentWindow:{},setAttribute(){},
    attachShadow(){const host=this;return {append(frame){host.token=frame.src.split("#")[1];}};},showPopover(){},remove(){this.removed=true;}};}}});
 await settle();
 return {page,native,browser,hosts,chrome,send,sent,posted,options:()=>({publicKey:{rpId:'example.com',challenge:new Uint8Array(32).fill(7),allowCredentials:[{type:'public-key',id:new Uint8Array([1])}]}}),
  zoom(value){zoom=value;chrome.tabs.onZoomChange.emit({tabId:7});},
  focus(value){focused=value;chrome.windows.onFocusChanged.emit(value?4:-1);},
  tabActive(value){active=value;chrome.tabs.onActivated.emit({tabId:value?7:8,windowId:4});},
  minimized(value){minimized=value;chrome.windows.onBoundsChanged.emit({id:4});},
  holdValidation(){holdValidation=true;},validate(index){validations[index]();},validations,
  setInlineVisible(value){inlineVisible=value;},setDocument(value){currentDocument=value;},
  pageOffer(message){window.postMessage(message);},
  async inline(from=sender(),mode='login'){
   const {token}=await send({action:'open-inline',mode},from);assert.ok(token,'inline session created');
   const p=port();p.name=`vault-inline:${token}`;p.sender={...sender(),frameId:2,origin:'chrome-extension://test',url:chrome.runtime.getURL(`picker.html#${token}`)};
   chrome.runtime.onConnect.emit(p);const picker=mountPicker(p,()=>now);await settle();
   p.postMessage({status:'locked'});return {port:p,picker,click(trusted=true){picker.unlock.events.click({isTrusted:trusted});}};
  },
  gesture(){gestures.pointerdown({isTrusted:true,type:'pointerdown'});},ageGesture(){now+=6000;},
  expire(delay){for(const [id,t] of [...timers])if(t.delay===delay){timers.delete(id);t.fn();}},
  navigation(){currentDocument='two';chrome.tabs.onUpdated.emit(7,{status:'loading'});},
  async complete(p,status='ok'){p.onMessage.emit({id:p.messages[0].id,status,...(status==='ok'?{passkey:JSON.stringify(result)}:{})});p.disconnect();await settle();}}
}

function mountPicker(port,now) {
 const document={hasFocus:()=>false};
 class Element {
  constructor(){this.children=[];this.events={};this.classList={toggle(){},add(){}};this.style={};}
  append(...nodes){this.children.push(...nodes);} replaceChildren(...nodes){this.children=nodes;}
  setAttribute(){} addEventListener(name,fn){this.events[name]=fn;} getBoundingClientRect(){return {height:60};}
 }
 const ids=Object.fromEntries(['status','unlock','entries','panel','retry','more'].map(id=>[id,new Element()]));
 document.getElementById=id=>ids[id];document.createElement=()=>new Element();document.createElementNS=()=>new Element();
 document.querySelectorAll=()=>[];
 const incoming=event(),post=port.postMessage;
 port.postMessage=m=>{post.call(port,m);incoming.emit(m);};
 vm.runInNewContext(sources[3],{document,innerHeight:60,Date:{now},location:{hash:'#fixture'},parent:{postMessage(){}},ResizeObserver:class{observe(){}},addEventListener(){},
  chrome:{runtime:{connect:()=>({postMessage:m=>{if(!port.disconnected)port.onMessage.emit(m);},onMessage:incoming,onDisconnect:port.onDisconnect})}}});
 return ids;
}


for(const conditional of [false,true]) test(`native panel owns no-gesture attempt; conditional=${conditional}`,async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.get({...f.options(),...(conditional?{mediation:'conditional'}:{})});
 await settle();assert.equal(f.native.length,1);
 const p=f.native[0],request=p.messages[0];
 assert.equal(request.mode,'passkey-get');assert.equal(request.choose,true);assert.equal(request.allowUnlock,true);
 assert.equal(request.focusPanel,!conditional,'conditional mediation leaves keyboard focus in Chrome');
 assert.equal(request.panel.windowID,4);assert.equal(request.panel.contentInset,88);
 assert.equal(f.hosts.length,0,'no web panel or credential metadata in DOM');
 assert.equal(f.browser.length,conditional?1:0);
 await f.complete(p);assert.equal((await pending).id,'AQ');
});

for (const mode of ['login', 'code']) test(`inline ${mode} unlock replaces and suppresses conditional offers`, async () => {
  const f = await fixture(), inline = await f.inline(undefined, mode);
  await f.complete(f.native[0], 'locked');
  const offer = () => f.send({action: 'passkey-offer', requestID: webcrypto.randomUUID(), options: '{}'});
  assert.ok((await offer()).token);
  await settle();
  const panel = f.native.at(-1);
  assert.equal(panel.messages[0].allowUnlock, true);
  f.ageGesture();
  inline.click();
  await settle();
  assert.equal(panel.disconnected, true);
  const unlock = f.native.at(-1);
  assert.equal(unlock.messages[0].mode, 'list-' + mode);
  assert.equal(unlock.messages[0].allowUnlock, true);
  assert.equal((await offer()).status, 'cancelled');
  assert.equal(f.native.at(-1), unlock);
  assert.equal(unlock.disconnected, false);
  f.navigation();
});

test('choosing an inline login dismisses the conditional panel and ignores its late result', async () => {
  const f = await fixture();
  const pending = f.page.navigator.credentials.get({...f.options(), mediation: 'conditional'});
  await settle();
  const panel = f.native[0], inline = await f.inline(), list = f.native.at(-1);
  const item = {id: webcrypto.randomUUID(), name: 'Public', username: 'public'};
  list.onMessage.emit({id: list.messages[0].id, status: 'suggestions', suggestions: [item]});
  await settle();
  assert.equal(panel.disconnected, false);
  f.ageGesture();
  inline.picker.entries.children[0].events.click({isTrusted: true});
  await settle();
  assert.equal(panel.disconnected, true);
  assert.equal(list.messages.at(-1).selectedItemID, item.id);
  assert.equal(list.disconnected, false);
  assert.equal((await f.send({action: 'passkey-offer', requestID: webcrypto.randomUUID(), options: '{}'})).status, 'cancelled');
  await f.complete(panel);
  assert.equal(f.posted.some(m => m.channel === 'vault-passkey-response' && m.status === 'ok'), false);
  f.browser[0].resolve('browser');
  assert.equal(await pending, 'browser');
  f.navigation();
});

test('a conditional offer cannot replace an explicit offer', async () => {
  const f = await fixture();
  const pending = f.page.navigator.credentials.get(f.options());
  await settle();
  const response = await f.send({action: 'passkey-offer', requestID: webcrypto.randomUUID(), options: '{}'});
  assert.equal(response.status, 'cancelled');
  assert.equal(f.native.length, 1);
  assert.equal(f.native[0].disconnected, false);
  await f.complete(f.native[0]);
  await pending;
});

test('trusted explicit unlocked get retains automatic sole-match intent',async()=>{
 const f=await fixture();f.gesture();const pending=f.page.navigator.credentials.get(f.options());await settle();
 assert.equal(f.native[0].messages[0].focusPanel,true,'the initial request takes focus');
 assert.equal(f.native[0].messages[0].choose,false);assert.equal(f.native[0].messages[0].mode,'passkey-get');
 await f.complete(f.native[0]);assert.equal((await pending).id,'AQ');
});

for(const kind of ['tab','app','minimize']) test(`panel hides and returns on ${kind} switch without replacing its port`,async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.get(f.options());await settle();
 const p=f.native[0];const change=kind==='tab'?f.tabActive:kind==='app'?f.focus:f.minimized;
 change(kind==='minimize');await settle();
 assert.equal(p.messages.at(-1).panel.visible,false);assert.equal(p.disconnected,false);
 change(kind!=='minimize');await settle();
 assert.equal(p.messages.at(-1).panel.visible,true);assert.equal(f.native.length,1);
 assert.equal(p.messages.at(-1).focusPanel,undefined,'state updates cannot request focus again');
 await f.complete(p);await pending;
});

test('native selection requires a fresh same-document confirmation',async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.get(f.options());await settle();
 const p=f.native[0],id=p.messages[0].id,confirmation=webcrypto.randomUUID();
 p.onMessage.emit({id,status:'confirm',confirmation});await settle();
 assert.equal(p.messages.at(-1).mode,'panel-confirm');assert.equal(p.messages.at(-1).confirmation,confirmation);
 assert.equal(p.messages.at(-1).panel.visible,true);
 await f.complete(p);await pending;
});

for(const kind of ['tab','app','minimize']) test(`hidden ${kind} cannot authorize native signing`,async()=>{
 const f=await fixture();const abort=new AbortController();
 const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}),{name:'AbortError'});await settle();
 const p=f.native[0];if(kind==='tab')f.tabActive(false);if(kind==='app')f.focus(false);if(kind==='minimize')f.minimized(true);await settle();
 p.onMessage.emit({id:p.messages[0].id,status:'confirm',confirmation:webcrypto.randomUUID()});await settle();
 assert.equal(p.messages.some(m=>m.mode==='panel-confirm'&&m.panel.visible),false);
 abort.abort();await settle();await pending;
});

for(const action of ['abort','navigation','timeout','close'])test(`pending get closes on ${action} and ignores late result`,async()=>{
 const f=await fixture(),abort=new AbortController();
 const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}));await settle();
 const p=f.native[0];if(action==='abort')abort.abort();if(action==='navigation')f.navigation();
 if(action==='timeout')f.expire(115000);if(action==='close')await f.complete(p,'cancelled');
 await settle();assert.equal(p.disconnected,true);await f.complete(p);if(action==='navigation'){abort.abort();await settle();}await pending;
 assert.equal(f.posted.filter(m=>m.channel==='vault-passkey-response'&&m.status==='ok').length,0);
});

for(const conditional of [false,true])test(`Use another provider closes native first; conditional=${conditional}`,async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.get({...f.options(),...(conditional?{mediation:'conditional'}:{})});
 await settle();await f.complete(f.native[0],'fallback');
 assert.equal(f.native[0].disconnected,true);assert.equal(f.browser.length,1);
 f.browser[0].resolve('browser');assert.equal(await pending,'browser');
});

test('replacing a conditional offer rejects a stale token and port',async()=>{
 const f=await fixture();const oldAbort=new AbortController();
 const old=f.page.navigator.credentials.get({...f.options(),mediation:'conditional',signal:oldAbort.signal});
 const oldRejected=assert.rejects(old);await settle();const stale=f.native[0];
 f.gesture();const pending=f.page.navigator.credentials.get(f.options());await settle();
 assert.equal(stale.disconnected,true);assert.equal(f.native.length,2);
 stale.onMessage.emit({id:stale.messages[0].id,status:'confirm',confirmation:webcrypto.randomUUID()});await settle();
 assert.equal(stale.messages.some(m=>m.mode==='panel-confirm'),false);
 await f.complete(stale);assert.equal(f.posted.some(m=>m.channel==='vault-passkey-response'&&m.status==='ok'),false);
 await f.complete(f.native[1]);await pending;oldAbort.abort();await oldRejected;
});

for(const delivery of ['confirm','ok'])test(`abort wins over delayed ${delivery} document validation`,async()=>{
 const f=await fixture();const abort=new AbortController();
 const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}),{name:'AbortError'});await settle();
 const p=f.native[0];f.holdValidation();
 p.onMessage.emit({id:p.messages[0].id,status:delivery,confirmation:webcrypto.randomUUID(),passkey:JSON.stringify(result)});await settle();
 abort.abort();await settle();
 for(let i=0;i<f.validations.length;i++)f.validate(i);await settle();
 assert.equal(p.messages.some(m=>m.mode==='panel-confirm'),false);
 assert.equal(f.posted.some(m=>m.channel==='vault-passkey-response'&&m.status==='ok'),false);
 await pending;
});

test('native errors do not inject a web notice or start an OS provider',async()=>{
 const f=await fixture();const abort=new AbortController();
 const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}),{name:'AbortError'});await settle();
 assert.equal(f.hosts.length,0);assert.equal(f.browser.length,0);
 abort.abort();await settle();await pending;
});

test('create without gesture still falls back without native unlock',async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.create(f.options());await settle();
 assert.equal(f.native.length,0);assert.equal(f.browser.length,1);f.browser[0].resolve('browser');await pending;
});

test('page-authored explicit conditional flag cannot enable automatic selection',async()=>{
 const f=await fixture();f.pageOffer({channel:'vault-passkey-offer',id:webcrypto.randomUUID(),explicit:true,options:JSON.stringify({publicKey:{}})});
 await settle();assert.equal(f.native[0].messages[0].choose,true);
 f.chrome.tabs.onRemoved.emit(7);
});

test('untrusted content origin cannot start a native panel',async()=>{
 const f=await fixture();
 await f.send({action:'passkey-offer',requestID:webcrypto.randomUUID(),options:'{}'},
 {tab:{id:7},frameId:0,documentId:'one',url:'https://evil.invalid',origin:'https://evil.invalid'});
 await settle();assert.equal(f.native.length,0);
});

test('tab switch during confirmation validation cannot restore signing authority',async()=>{
 const f=await fixture(),abort=new AbortController();
 const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}),{name:'AbortError'});await settle();
 const p=f.native[0];f.holdValidation();
 p.onMessage.emit({id:p.messages[0].id,status:'confirm',confirmation:webcrypto.randomUUID()});await settle();
 f.tabActive(false);await settle();
 f.validate(0);await settle();
 const confirmation=p.messages.find(m=>m.mode==='panel-confirm');
 assert.ok(confirmation);assert.equal(confirmation.panel.visible,false);assert.equal(confirmation.panel.activeTab,false);
 abort.abort();await settle();for(let i=1;i<f.validations.length;i++)f.validate(i);await settle();await pending;
});

test('page zoom does not move the native content-area anchor',async()=>{
 const f=await fixture();const pending=f.page.navigator.credentials.get(f.options());await settle();
 const p=f.native[0];assert.equal(p.messages[0].panel.contentInset,88);
 f.zoom(2);await settle();assert.equal(p.messages.at(-1).panel.contentInset,88);
 f.zoom(0.5);await settle();assert.equal(p.messages.at(-1).panel.contentInset,88);
 await f.complete(p);await pending;
});

test('tab change during first geometry read sends no control frame before its request',async()=>{
 const f=await fixture();f.holdValidation();
 const abort=new AbortController();const pending=assert.rejects(f.page.navigator.credentials.get({...f.options(),signal:abort.signal}),{name:'AbortError'});
 await settle();
 f.validate(0);await settle(); // trustedContent validation, then the first geometry read waits
 const p=f.native[0];assert.equal(p.messages.length,0);
 f.tabActive(false);await settle();assert.equal(p.messages.length,0);
 f.validate(1);await settle();
 assert.equal(p.messages[0].mode,'passkey-get');
 assert.equal(p.messages[0].panel.activeTab,false);
 abort.abort();await settle();for(let i=2;i<f.validations.length;i++)f.validate(i);await settle();await pending;
});

test('a periodic panel sample cannot invalidate a concurrent confirmation', async () => {
  const f = await fixture(), abort = new AbortController();
  const pending = assert.rejects(f.page.navigator.credentials.get({...f.options(), signal: abort.signal}), {name: 'AbortError'});
  await settle();
  const p = f.native[0];
  f.holdValidation();
  f.expire(500);
  await settle();
  p.onMessage.emit({id: p.messages[0].id, status: 'confirm', confirmation: webcrypto.randomUUID()});
  await settle();
  assert.equal(f.validations.length, 1);
  f.validate(0); await settle();
  f.validate(1); await settle();
  const confirmation = p.messages.find(m => m.mode === 'panel-confirm');
  assert.equal(confirmation.panel.activeTab, true);
  assert.equal(confirmation.panel.visible, true);
  abort.abort(); await pending;
});

test('stale status failure and passive tab activation leave an interactive unlock alone', async () => {
  const f = await fixture(), inline = await f.inline();
  await f.complete(f.native[0], 'locked');
  f.expire(2000); await settle();
  const probe = f.native.at(-1);
  assert.equal(probe.messages[0].mode, 'status');
  inline.port.onMessage.emit({action: 'unlock'}); await settle();
  const unlock = f.native.at(-1);
  assert.equal(unlock.messages[0].allowUnlock, true);
  probe.onMessage.emit({id: probe.messages[0].id, status: 'transport-error'});
  await settle();
  f.tabActive(false); await settle();
  assert.equal(unlock.disconnected, false);
  assert.equal(inline.port.messages.some(m => m.status === 'error'), false);
  f.navigation();
  assert.equal(unlock.disconnected, true);
});
