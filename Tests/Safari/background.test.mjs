import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';

function fixture() {
  const tab = {id: 7, active: true, url: 'https://id.laravel.com/login'};
  let documentID = 'public-document', onMessage, onConnect, nativeStatus = 'suggestions', nativeFails = false, poll;
  const requests = [], injections = [], replies = [], refreshed = [], messages = [], timers = new Set();
  const api = {
    runtime: {getManifest:()=>({version:'fixture'}),getURL:p=>`safari-web-extension://vault/${p}`,onMessage:{addListener:f=>onMessage=f},onConnect:{addListener:f=>onConnect=f},
      async sendNativeMessage(host, r) { requests.push(r);
        if (nativeFails) throw new Error('test transport failure');
        if (r.action === 'stage-save') return {id:r.id,status:'staged',token:'pending-save'};
        if (r.action === 'review-save') return {id:r.id,status:'save-review',canCreate:true,website:'https://id.laravel.com',username:'public',suggestions:[]};
        if (r.action === 'save') return {id:r.id,status:'saved'};
        if (r.action === 'generate') return {id:r.id,status:'generated',credential:{mode:'new-password',password:'public-generated-password'}};
        if (r.action === 'list') return {id:r.id,status:nativeStatus,token:'native-offer',suggestions:[{id:'second',name:'Public',username:'public-user'}]};
        if (r.action === 'continue') return {id:r.id,status:nativeStatus === 'ok' ? 'ok':'none',token:'receipt',itemID:'second',credential:{mode:r.mode,password:'public-password',code:'123456',expiresAt:Date.now()+30000}};
        if (r.action === 'select') return {id:r.id,status:'ok',token:'receipt',itemID:'second',credential:{mode:r.mode,password:'public-password'}};
        if (r.action === 'commit') return {id:r.id,status:'committed'};
        return {id:r.id,status:'unlocked'};
      }},
    tabs: {get:async()=>({...tab}),sendMessage:async(id,m)=>{messages.push(m);return {visible:true}},onRemoved:{addListener(){}}},
    scripting:{async executeScript({func,args,files,target}) {
      if (files) {refreshed.push({files,target});return [];}
      if (!args) return [{result:{document:documentID,url:tab.url,visible:true}}];
      injections.push(args);
      if (args[1].startsWith('inspect')) return [{result:{mode:args[1].includes('code')?'code':'login'}}];
      return [{result:args[1]==='submit-login'?{submitted:true}:{filled:true,loginStage:'username',canSubmit:true}}];
    }}
  };
  const context = {browser:api,URL,crypto:webcrypto,Date,console,
    setTimeout(fn,ms){const id=setTimeout(fn,ms);id.unref();timers.add(id);return id},clearTimeout,
    setInterval(fn){poll=fn;return 1},clearInterval(){}};
  vm.runInNewContext(fs.readFileSync(new URL('../../SafariExtension/background.js',import.meta.url),'utf8'),context);
  const sender = () => ({tab:{id:7},frameId:0,url:tab.url});
  const send = (m,s=sender()) => new Promise(resolve=>{onMessage({documentID,contentVersion:'fixture',...m},s,resolve)});
  function connect(token, changes={}) {
    let message, disconnected=false;
    const port={name:`vault-inline:${token}`,sender:{tab:{id:7},frameId:1,url:`safari-web-extension://vault/picker.html#${token}`,...changes},
      postMessage:r=>replies.push(r),disconnect(){disconnected=true},onMessage:{addListener:f=>message=f},onDisconnect:{addListener(){}}};
    onConnect(port);return {send:m=>message?.(m),disconnected:()=>disconnected};
  }
  return {tab,requests,injections,replies,refreshed,messages,send,connect,setDocument:v=>documentID=v,setStatus:v=>nativeStatus=v,
    setNativeFailure:v=>nativeFails=v,poll:()=>poll(),
    dispose(){for(const id of timers)clearTimeout(id)}};
}
const tick = () => new Promise(r=>setTimeout(r,20));

test('Safari rejects child frames, stale documents, HTTP and mismatched origins before native access',async()=>{
  const f=fixture();try {
    for(const sender of [{tab:{id:7},frameId:1,url:f.tab.url},{tab:{id:7},frameId:0,url:'https://attacker.invalid'}]) {
      assert.equal(Object.keys(await f.send({action:'open-inline',mode:'login'},sender)).length,0);
    }
    assert.equal(Object.keys(await f.send({action:'open-inline',mode:'login',documentID:'stale'})).length,0);
    f.tab.url='http://id.laravel.com';
    assert.equal(Object.keys(await f.send({action:'open-inline',mode:'login'})).length,0);
    assert.equal(f.requests.length,0);
  } finally {f.dispose()}
});
test('native status transport failure keeps the picker connected and retryable without retaining rows',async()=>{
  const f=fixture();try {
    const {token}=await f.send({action:'open-inline',mode:'login'});
    const port=f.connect(token);port.send({action:'load'});await tick();
    f.setNativeFailure(true);await f.poll();
    assert.equal(port.disconnected(),false);
    assert.equal(f.replies.at(-1).status,'error');
    const selects=f.requests.filter(r=>r.action==='select').length;
    port.send({action:'select',itemID:'second'});await tick();
    assert.equal(f.requests.filter(r=>r.action==='select').length,selects);
    f.setNativeFailure(false);port.send({action:'unlock'});await tick();
    assert.equal(f.replies.at(-1).status,'suggestions');
  } finally {f.dispose()}
});
test('picker metadata stays in extension frame; selection fills and commits before submission',async()=>{
  const f=fixture();try {
    const opened=await f.send({action:'open-inline',mode:'login'});
    assert.equal(Object.keys(opened).join(),'token');
    const port=f.connect(opened.token);port.send({action:'load'});await tick();
    assert.equal(f.replies[0].status,'suggestions');
    assert.equal(f.requests[0].allowUnlock,false);
    port.send({action:'select',itemID:'second'});await tick();
    assert.equal(f.requests.find(r=>r.action==='commit').stage,'username');
    assert.equal(f.injections.at(-1)[1],'submit-login');
    assert.ok(f.injections.some(args=>args[1]==='login'&&args[3]?.password==='public-password'));
  } finally {f.dispose()}
});
test('navigation after suggestions prevents credential release',async()=>{
  const f=fixture();try {
    const {token}=await f.send({action:'open-inline',mode:'login'});
    const port=f.connect(token);port.send({action:'load'});await tick();
    f.setDocument('replacement');port.send({action:'select',itemID:'second'});await tick();
    assert.equal(f.requests.some(r=>r.action==='select'),false);
    assert.equal(f.injections.some(args=>args[1]==='login'),false);
  } finally {f.dispose()}
});
test('page frame cannot impersonate the extension picker',async()=>{
  const f=fixture();try {
    const {token}=await f.send({action:'open-inline',mode:'login'});
    assert.equal(f.connect(token,{url:'https://id.laravel.com/picker.html'}).disconnected(),true);
    assert.equal(f.connect(token,{tab:{id:8}}).disconnected(),true);
    assert.equal(f.requests.length,0);
  } finally {f.dispose()}
});
test('automatic OTP commits the bound account before submission without prompting',async()=>{
  const f=fixture();try {
    f.setStatus('ok');
    const result=await f.send({action:'automatic-code'});
    assert.equal(result.filled,true);
    assert.equal(f.requests[0].action,'continue');
    assert.equal(f.requests[0].allowUnlock,false);
    assert.equal(f.requests[1].action,'commit');
    assert.equal(f.requests[1].stage,'code');
    assert.equal(f.injections.some(args=>args[1]==='submit-login'),true);
  } finally {f.dispose()}
});
test('only explicit picker unlock requests biometrics',async()=>{
  const f=fixture();try {
    f.setStatus('locked');
    const {token}=await f.send({action:'open-inline',mode:'login'});
    const port=f.connect(token);port.send({action:'load'});await tick();
    assert.equal(f.requests[0].allowUnlock,false);
    port.send({action:'unlock'});await tick();
    assert.equal(f.requests[1].allowUnlock,true);
  } finally {f.dispose()}
});

test('old injected content is replaced once per authenticated document before opening or accessing native data',async()=>{
  const f=fixture();try {
    await Promise.all([
      f.send({action:'open-inline',mode:'login',contentVersion:undefined}),
      f.send({action:'automatic-login',contentVersion:'old'})]);
    assert.equal(f.refreshed.length,1);assert.equal(f.requests.length,0);
    assert.deepEqual(Array.from(f.refreshed[0].files),['content.js','inline.js']);
    assert.equal(f.refreshed[0].target.tabId,7);
    assert.deepEqual(Array.from(f.refreshed[0].target.frameIds),[0]);
    const current=await f.send({action:'open-inline',mode:'login'});
    assert.ok(current.token);assert.equal(f.refreshed.length,1);
    f.setDocument('another-document');
    await f.send({action:'open-inline',mode:'login',contentVersion:'old'});
    assert.equal(f.refreshed.length,2);
  } finally {f.dispose()}
});

test('explicit Generate unlocks once, uses SDK native action, and fills only new-password operation without submission', async()=>{
  const f=fixture();try {
    const {token}=await f.send({action:'open-inline',mode:'new-password'});
    const port=f.connect(token);port.send({action:'generate'});await tick();
    assert.equal(f.requests.find(r=>r.action==='list').allowUnlock,true);
    assert.ok(f.requests.some(r=>r.action==='generate'));
    assert.ok(f.injections.some(a=>a[1]==='generate-fill'&&a[3]?.password==='public-generated-password'));
    assert.equal(f.injections.some(a=>a[1]==='submit-login'),false);
    assert.equal(f.requests.some(r=>r.action==='save'),false);
  } finally {f.dispose()}
});
test('submit capture from verified document can stage across same-origin navigation, but saving needs protected confirmation',async()=>{
  const f=fixture();try {
    await f.send({action:'open-inline',mode:'new-password'});
    const sender={tab:{id:7},frameId:0,url:f.tab.url};
    f.setDocument('landing');f.tab.url='https://id.laravel.com/done';
    await f.send({action:'capture-password',documentID:'public-document',username:'public',password:'public-new'},sender);
    assert.equal(f.requests.filter(r=>r.action==='stage-save').length,1);
    assert.equal(f.requests.some(r=>r.action==='save'),false);
    const shown=f.messages.find(m=>m.action==='show-save');assert.ok(shown?.token);
    const port=f.connect(shown.token);port.send({action:'load'});await tick();
    assert.equal(f.replies.at(-1).status,'save-review');
    port.send({action:'save',itemID:'not-offered'});await tick();
    assert.equal(f.requests.some(r=>r.action==='save'),false);
    port.send({action:'save',username:'public'});await tick();
    assert.equal(f.requests.filter(r=>r.action==='save').length,1);
  } finally {f.dispose()}
});
test('submit capture refuses unknown document, child frame, replay, inactive tab and changed origin',async()=>{
  for(const mutation of ['unknown','child','inactive','origin']) {
    const f=fixture();try {
      await f.send({action:'open-inline',mode:'login'});
      const sender={tab:{id:7},frameId:mutation==='child'?1:0,url:f.tab.url};
      if(mutation==='inactive')f.tab.active=false;
      if(mutation==='origin')f.tab.url='https://forge.laravel.com';
      await f.send({action:'capture-password',documentID:mutation==='unknown'?'unknown':'public-document',username:'public',password:'public'},sender);
      assert.equal(f.requests.some(r=>r.action==='stage-save'),false,mutation);
    } finally {f.dispose()}
  }
  const f=fixture();try {
    await f.send({action:'open-inline',mode:'login'});
    const m={action:'capture-password',username:'public',password:'public'};
    await f.send(m);await f.send(m);
    assert.equal(f.requests.filter(r=>r.action==='stage-save').length,1);
  } finally {f.dispose()}
});

test('submit capture survives a same-origin route change between focus and submit, not an origin change',async()=>{
  for(const [url,staged] of [['https://id.laravel.com/login/password',1],['https://forge.laravel.com/login',0]]) {
    const f=fixture();try {
      await f.send({action:'open-inline',mode:'login'});
      await f.send({action:'capture-password',documentID:'public-document',username:'public',password:'public'},{tab:{id:7},frameId:0,url});
      assert.equal(f.requests.filter(r=>r.action==='stage-save').length,staged,url);
    } finally {f.dispose()}
  }
});

test('a save picker opened before navigation cannot suppress the new document confirmation',async()=>{
  const f=fixture();try {
    await f.send({action:'open-inline',mode:'new-password'});
    await f.send({action:'capture-password',username:'public',password:'public'});
    const first=f.messages.find(m=>m.action==='show-save');assert.ok(first);
    f.setDocument('landing');f.tab.url='https://id.laravel.com/done';
    await f.send({action:'resume-save'});
    const shows=f.messages.filter(m=>m.action==='show-save');
    assert.equal(shows.length,2);assert.notEqual(shows[0].token,shows[1].token);
    assert.equal(shows[1].documentID,'landing');
  } finally {f.dispose()}
});
test('Safari rejects inline card requests before inspecting the page or contacting Vault',async()=>{
  const f=fixture();try {
    const reply=await f.send({action:'open-inline',mode:'card'});
    assert.equal(reply.token,undefined);
    assert.equal(f.injections.length,0);
    assert.equal(f.requests.length,0);
  } finally {f.dispose()}
});
