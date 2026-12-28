import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';

function fixture() {
  const tab = {id: 7, active: true, url: 'https://id.laravel.com/login'};
  let documentID = 'public-document', onMessage, onConnect, onRemoved, onUpdated, nativeStatus = 'suggestions', nativeFails = false, poll, onNative, visible = true, outcome = null;
  const stored = {}, requests = [], injections = [], replies = [], refreshed = [], messages = [], timers = new Set();
  const api = {
    runtime: {getManifest:()=>({version:'fixture'}),getURL:p=>`safari-web-extension://vault/${p}`,onMessage:{addListener:f=>onMessage=f},onConnect:{addListener:f=>onConnect=f},
      async sendNativeMessage(host, r) { requests.push(r);
        const scripted = await onNative?.(r); if (scripted) return {id:r.id,...scripted};
        if (nativeFails) throw new Error('test transport failure');
        if (r.action === 'stage-save') return {id:r.id,status:'staged',token:'pending-save'};
        if (r.action === 'review-save') return {id:r.id,status:'save-review',canCreate:true,website:'https://id.laravel.com',username:'public',suggestions:[]};
        if (r.action === 'save') return {id:r.id,status:'saved'};
        if (r.action === 'generate') return {id:r.id,status:'generated',credential:{mode:'new-password',password:'public-generated-password'}};
        if (r.action === 'list') return {id:r.id,status:nativeStatus,token:'native-offer',suggestions:[{id:'second',name:'Public',username:'public-user'}]};
        if (r.action === 'continue') return {id:r.id,status:nativeStatus === 'ok' ? 'ok':'none',token:'receipt',itemID:'second',credential:{mode:r.mode,password:'public-password',code:'123456',expiresAt:Date.now()+30000}};
        if (r.action === 'select') return {id:r.id,status:'ok',token:'receipt',itemID:'second',credential:{mode:r.mode,password:'public-password'}};
        if (r.action === 'commit') return {id:r.id,status:'committed'};
        if (r.action === 'remember-username') return {id:r.id,status:r.username ? 'remembered' : 'forgotten'};
        return {id:r.id,status:'unlocked'};
      }},
    tabs: {get:async()=>({...tab}),sendMessage:async(id,m)=>{messages.push(m);return {visible}},onRemoved:{addListener:f=>onRemoved=f},onUpdated:{addListener:f=>onUpdated=f}},
    storage:{session:{async get(key){return key in stored?{[key]:structuredClone(stored[key])}:{};},async set(value){Object.assign(stored,structuredClone(value));},async remove(key){delete stored[key];}}},
    scripting:{async executeScript({func,args,files,target}) {
      if (files) {refreshed.push({files,target});return [];}
      if (!args) return [{result:{document:documentID,url:tab.url,visible:true}}];
      injections.push(args);
      if (args[1].startsWith('inspect')) return [{result:{mode:args[1].includes('code')?'code':'login'}}];
      if (outcome) return [{result:outcome}];
      return [{result:args[1]==='submit-login'?{submitted:true}:{filled:true,loginStage:'username',canSubmit:true}}];
    }}
  };
  const context = {browser:api,URL,TextEncoder,TextDecoder,crypto:webcrypto,Date,console,
    setTimeout(fn,ms){const id=setTimeout(fn,ms);id.unref();timers.add(id);return id},clearTimeout,
    setInterval(fn){poll=fn;return 1},clearInterval(){}};
  // Safari can stop the background page and start it again: variables go, session storage stays.
  const run = () => vm.runInNewContext(fs.readFileSync(new URL('../../SafariExtension/background.js',import.meta.url),'utf8'),{...context});
  run();
  const sender = () => ({tab:{id:7},frameId:0,url:tab.url});
  const send = (m,s=sender()) => new Promise(resolve=>{onMessage({documentID,contentVersion:'fixture',...m},s,resolve)});
  function connect(token, changes={}) {
    let message, disconnect, disconnected=false;
    const port={name:`vault-inline:${token}`,sender:{tab:{id:7},frameId:1,url:`safari-web-extension://vault/picker.html#${token}`,...changes},
      postMessage:r=>replies.push(r),disconnect(){disconnected=true},onMessage:{addListener:f=>message=f},onDisconnect:{addListener:f=>{disconnect=f}}};
    onConnect(port);return {send:m=>message?.(m),drop:()=>disconnect(),disconnected:()=>disconnected};
  }
  return {tab,requests,injections,replies,refreshed,messages,send,connect,setDocument:v=>documentID=v,setStatus:v=>nativeStatus=v,
    setNativeFailure:v=>nativeFails=v,setNative:f=>onNative=f,setVisible:v=>visible=v,setOutcome:v=>outcome=v,poll:()=>poll(),closeTab:id=>onRemoved(id),stored,restart:()=>run(),
    visit(url,{id=7,change={status:'loading'}}={}){if(id===7){tab.url=url;documentID+='+';}onUpdated(id,change,{id,url:url.startsWith('https:')?url:''});},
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

// Native lists answer when the test says so, each with its own offer. `held` models the
// broker: an unlock nothing has used ends when its last offer is cancelled.
async function listing(query='',{field='username',load=true}={}) {
  const f=fixture(),lists=[],held=new Set(),spent=new Set(),picks=[];let count=0,relocked=false;
  f.setNative(r=>{
    // Vault uses up the offer for a pick and issues a receipt for the credential.
    if(r.action==='select'&&f.holdPicks)return new Promise((resolve,reject)=>picks.push({fail:reject,ok(){
      const token=`receipt-${++count}`;held.delete(r.token);spent.add(r.token);held.add(token);
      resolve({status:'ok',token,itemID:r.itemID,credential:{mode:'login',username:'public',password:'public-password'}});return token;}}));
    if(r.action==='commit'&&f.holdPicks){held.delete(r.token);return {status:'committed'};}
    if(r.action==='cancel'&&spent.has(r.token)){relocked||=held.size===0;return {status:'cancelled'};}
    if(r.action==='cancel'){assert.ok(held.delete(r.token),`offer ${r.token} is cancelled once`);relocked||=held.size===0;return {status:'cancelled'};}
    if(r.action==='icon')return new Promise(resolve=>lists.icons.push({r,resolve}));
    if(r.action!=='list')return null;
    return new Promise((resolve,reject)=>lists.push({query:r.query,allowUnlock:r.allowUnlock,fail:reject,answer:resolve,
      reply(ids,extra={}){const token=`offer-${++count}`;held.add(token);resolve({status:'suggestions',token,totalCount:ids.length,
        suggestions:ids.map(id=>({id,name:id,username:id})),...extra});return token;}}));
  });
  lists.icons=[];
  const {token}=await f.send({action:'open-inline',mode:'login',field,query});
  const port=f.connect(token);if(load){port.send({action:'load'});await tick();}
  return {...f,hold(){f.holdPicks=true;},picks,token,port,lists,held,relocked:()=>relocked,
    invalidate:extra=>f.send({action:'invalidate-inline',token,...extra}),filter:(query,extra)=>f.send({action:'filter-inline',token,query,...extra}),
    shown:()=>f.replies.filter(r=>r.status==='suggestions'),selects:()=>f.requests.filter(r=>r.action==='select').map(r=>[r.token,r.itemID])};
}
test('typing lists the exact-host logins for the text and takes the new offer before the old one goes',async()=>{
  const f=await listing(' pub ');try {
    assert.equal(f.lists[0].query,'pub');const first=f.lists[0].reply(['one','two'],{totalCount:55});await tick();
    assert.equal(f.shown()[0].totalCount,55);assert.equal('filterUpdate' in f.shown()[0],false);
    await f.invalidate();assert.equal(f.replies.at(-1).status,'filtering');
    f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[],'withdrawn before the filter is sent');
    await f.filter('two');await tick();assert.equal(f.lists[1].query,'two');assert.equal(f.lists[1].allowUnlock,false);
    assert.deepEqual([...f.held],[first],'the old offer keeps an unused unlock alive');
    const second=f.lists[1].reply(['two']);await tick();
    assert.deepEqual([...f.held],[second]);assert.equal(f.relocked(),false);
    assert.equal(f.shown()[1].filterUpdate,true);
    f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[]);
    // No match, then a cleared field.
    await f.filter('none');await tick();f.lists[2].reply([]);await tick();assert.equal(f.shown()[2].suggestions.length,0);
    await f.filter('');await tick();assert.equal(f.lists[3].query,undefined);const last=f.lists[3].reply(['one','two']);await tick();
    assert.equal(f.relocked(),false);f.held.delete(last);// select consumes it
    f.held.add(last);f.port.send({action:'select',itemID:'one'});await tick();
    assert.deepEqual(f.selects(),[[last,'one']]);
    const options=f.injections.find(args=>args[1]==='login')[4];assert.equal(options.replaceUsernameToken,f.token);assert.equal(options.automaticPassword,false);
  } finally {f.dispose()}
});
test('one list is in flight, only the newest text follows, and superseded offers do not leak or relock Vault',async()=>{
  const f=await listing();try {
    f.port.send({action:'unlock'});await f.filter('a');await f.filter('ab');await tick();assert.equal(f.lists.length,1);
    f.lists[0].reply(['one']);await tick();
    assert.equal(f.shown().length,0);assert.equal(f.lists.length,2);assert.equal(f.lists[1].query,'ab');assert.equal(f.relocked(),false);
    await f.filter('abc');await f.filter('abcd');await tick();assert.equal(f.lists.length,2);
    f.lists[1].reply(['one']);await tick();assert.equal(f.shown().length,0);assert.equal(f.lists[2].query,'abcd');assert.equal(f.held.size,1);
    f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[]);
    // Still typing when the reply comes: not shown, one offer held, nothing asked yet.
    await f.invalidate();f.lists[2].reply(['one']);await tick();
    assert.equal(f.shown().length,0);assert.equal(f.lists.length,3);assert.equal(f.held.size,1);assert.equal(f.relocked(),false);
    await f.poll();assert.equal(f.lists.length,3,'the status poll does not list half-typed text');
    await f.filter('abcde');await tick();f.lists[3].reply(['two']);await tick();
    assert.deepEqual(f.shown().map(r=>r.suggestions[0].id),['two']);assert.equal(f.held.size,1);assert.equal(f.relocked(),false);
  } finally {f.dispose()}
});
test('a failed replacement cancels the earlier offer and leaves nothing to select',async()=>{
  for(const failure of ['transport','error','hidden','locked']) {
    const f=await listing();try {
      f.lists[0].reply(['one']);await tick();await f.filter('pub');await tick();
      if(failure==='transport')f.lists[1].fail(new Error('test transport failure'));
      if(failure==='error')f.lists[1].answer({status:'error',message:'Public failure'});
      if(failure==='locked')f.lists[1].answer({status:'locked'});
      if(failure==='hidden'){f.setVisible(false);f.lists[1].reply(['one']);}
      await tick();assert.equal(f.held.size,0,failure);assert.equal(f.replies.at(-1).status,failure==='locked'?'locked':'error');
      f.setVisible(true);f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[]);
      // Try again, or Unlock, lists the text that is in the field now.
      f.port.send({action:'unlock'});await tick();assert.equal(f.lists[2].query,'pub');
    } finally {f.dispose()}
  }
});
test('closing or changing the field during a replacement cancels both offers, once each',async()=>{
  for(const how of ['close','field','disconnect']) {
    const f=await listing();try {
      f.lists[0].reply(['one']);await tick();await f.filter('pub');await tick();const count=f.shown().length;
      if(how==='close')await f.send({action:'close-inline',token:f.token});
      if(how==='field')await f.send({action:'open-inline',mode:'login',field:'password'});
      if(how==='disconnect')f.port.drop();
      await tick();assert.equal(f.held.size,0,'the earlier offer');
      f.lists[1].reply(['one']);await tick();assert.equal(f.held.size,0,'the orphan');
      assert.equal(f.shown().length,count);await f.filter('late');await tick();assert.equal(f.lists.length,2);
    } finally {f.dispose()}
  }
});
test('icons of a replaced list stop at once',async()=>{
  const f=await listing();try {
    f.lists[0].reply(['one','two','three']);await tick();assert.equal(f.lists.icons.length,1);
    await f.invalidate();f.lists.icons[0].resolve({status:'icon',iconData:'aWNvbg=='});await tick();
    assert.equal(f.lists.icons.length,1);assert.equal(f.replies.some(r=>r.status==='icon'),false);
    await f.filter('t');await tick();const offer=f.lists[1].reply(['two','three']);await tick();
    assert.equal(f.lists.icons.length,2);assert.equal(f.lists.icons[1].r.token,offer);
    f.lists.icons[1].resolve({status:'icon',iconData:'aWNvbg=='});await tick();
    assert.equal(f.replies.filter(r=>r.status==='icon').length,1);assert.equal(f.lists.icons.length,3);
  } finally {f.dispose()}
});
test('a pick that is still checked stops when the user types',async()=>{
  const f=await listing();try {
    f.lists[0].reply(['one']);await tick();
    f.port.send({action:'select',itemID:'one'});await f.invalidate();await tick();assert.deepEqual(f.selects(),[]);
    await f.filter('one');await tick();f.lists[1].reply(['one']);await tick();
    f.port.send({action:'select',itemID:'one'});await tick();assert.equal(f.selects().length,1);
  } finally {f.dispose()}
});
const written=f=>f.injections.filter(args=>['login','submit-login'].includes(args[1]));
const commits=f=>f.requests.filter(r=>r.action==='commit').length;
// The late reply can arrive while the user still types, while the new list is on its way or
// after it. In each case nothing is written, committed or submitted and no offer leaks.
for(const moment of ['before the filter','before the new list','after the new list','as a failure'])test(`an edit withdraws a pick Safari already sent; its reply comes ${moment}`,async()=>{
  const f=await listing('pub');f.hold();try {
    f.lists[0].reply(['one']);await tick();f.port.send({action:'select',itemID:'one'});await tick();assert.equal(f.picks.length,1);
    await f.invalidate({edit:1});assert.equal(f.replies.at(-1).status,'filtering');
    const late=async()=>{if(moment==='as a failure')f.picks[0].fail(new Error('test transport failure'));else f.picks[0].ok();await tick();};
    if(['before the filter','as a failure'].includes(moment))await late();
    await f.filter('publ',{edit:1});await tick();assert.equal(f.lists[1].query,'publ');assert.equal(f.lists[1].allowUnlock,false);
    if(moment==='before the new list')await late();
    const offer=f.lists[1].reply(['one','two']);await tick();
    if(moment==='after the new list')await late();
    assert.deepEqual(written(f),[]);assert.equal(commits(f),0);assert.deepEqual([...f.held],[offer]);assert.equal(f.relocked(),false);
    assert.ok(!f.replies.some(r=>r.status==='error'));assert.equal(f.port.disconnected(),false);
    f.port.send({action:'select',itemID:'two'});await tick();f.picks[1].ok();await tick();
    assert.deepEqual(f.selects().at(-1),[offer,'two']);const fill=written(f)[0];
    assert.equal(fill[1],'login');assert.equal(fill[4].pickedEdit,1);assert.equal(fill[4].replaceUsernameToken,f.token);assert.equal(commits(f),1);
  } finally {f.dispose()}
});
test('a new pick does not wait for the reply to a withdrawn one',async()=>{
  const f=await listing('pub');f.hold();try {
    f.lists[0].reply(['one']);await tick();f.port.send({action:'select',itemID:'one'});await tick();
    await f.filter('publ',{edit:1});await tick();f.lists[1].reply(['two']);await tick();
    f.port.send({action:'select',itemID:'two'});await tick();assert.equal(f.picks.length,2);
    f.picks[0].ok();await tick();assert.deepEqual(written(f),[]);
    f.picks[1].ok();await tick();assert.equal(written(f).filter(args=>args[1]==='login').length,1);assert.equal(f.held.size,0);assert.equal(commits(f),1);
  } finally {f.dispose()}
});
test('an edit the page saw first stops the fill, and a closed picker cancels the late receipt',async()=>{
  const f=await listing('pub');f.hold();try {
    f.lists[0].reply(['one']);await tick();f.port.send({action:'select',itemID:'one'});await tick();
    f.setOutcome({superseded:true});const receipt=f.picks[0].ok();await tick();f.setOutcome(null);
    assert.equal(commits(f),0);assert.equal(f.injections.some(args=>args[1]==='submit-login'),false);assert.deepEqual([...f.held],[receipt]);assert.ok(!f.replies.some(r=>r.status==='error'),'a withdrawn pick is not an error');assert.equal(f.relocked(),false);
    await f.filter('publ',{edit:1});await tick();const offer=f.lists[1].reply(['one']);await tick();assert.deepEqual([...f.held],[offer]);
    f.port.send({action:'select',itemID:'one'});await tick();await f.send({action:'close-inline',token:f.token});
    const before=written(f).length;f.picks[1].ok();await tick();assert.equal(f.held.size,0);assert.equal(written(f).length,before);assert.equal(commits(f),0);
  } finally {f.dispose()}
});
test('only the exact document of a username picker can filter it, never a password or code picker',async()=>{
  const f=await listing();try {
    f.lists[0].reply(['one']);await tick();const count=f.replies.length;
    const from=(changes,extra={})=>f.send({action:'filter-inline',token:f.token,query:'stolen',...extra},{tab:{id:7},frameId:0,url:f.tab.url,...changes});
    await from({tab:{id:8}});await from({frameId:1});await from({url:'https://attacker.invalid'});await from({},{documentID:'other'});await tick();
    assert.equal(f.lists.length,1);assert.equal(f.replies.filter(r=>r.status==='filtering').length,0);assert.ok(f.replies.length>=count);
    await f.filter('é'.repeat(200));await tick();assert.equal(f.lists[1].query,'é'.repeat(128));
  } finally {f.dispose()}
  const g=await listing('public-secret',{field:'password'});try {
    assert.equal(g.lists[0].query,undefined);g.lists[0].reply(['one']);await tick();await g.filter('public-secret');await tick();
    assert.equal(g.lists.length,1);assert.equal(JSON.stringify(g.requests).includes('public-secret'),false);
    g.port.send({action:'select',itemID:'one'});await tick();
    assert.equal('replaceUsernameToken' in g.injections.find(args=>args[1]==='login')[4],false);
  } finally {g.dispose()}
});
test('the picker height is passed on without a fixed limit, and only real heights are',async()=>{
  const f=await listing();try {
    for(const height of [900,-5,NaN,Infinity,'80',undefined])f.port.send({action:'resize',height});await tick();
    assert.deepEqual(f.messages.filter(m=>m.action==='resize-inline').map(m=>m.height),[900,40]);
  } finally {f.dispose()}
});

const remembered=f=>f.requests.filter(r=>r.action==='remember-username');
test('a typed step-1 username goes to Vault memory only, also when the page is already gone',async()=>{
  const f=fixture();try {
    const sender={tab:{id:7},frameId:0,url:f.tab.url},send=(username,s=sender,extra={})=>f.send({action:'remember-step1-username',username,...extra},s);
    f.setDocument('landing');f.tab.url='https://id.laravel.com/password';
    await send(' ann@example.com ',sender,{documentID:'public-document'});
    const [first]=remembered(f);assert.deepEqual([first.username,first.tab,first.document,first.allowUnlock],['ann@example.com',7,'public-document',false]);
    assert.equal(new URL(first.url).origin,'https://id.laravel.com');assert.equal(f.injections.length,0);
    for(const [username,s,extra] of [['x',{...sender,frameId:1}],['x',{...sender,url:'https://attacker.invalid/'}],['x',{...sender,url:'http://id.laravel.com/'}],
      ['x',{...sender,tab:undefined}],['x',sender,{contentVersion:'old'}],['x',sender,{documentID:undefined}],['  '],['é'.repeat(129)],[null]])await send(username,s,extra);
    f.tab.url='https://forge.laravel.com/';await send('x');
    assert.equal(remembered(f).length,1);
    f.closeTab(8);await tick();assert.equal(remembered(f).length,1);
    f.closeTab(7);f.closeTab(7);await tick();assert.equal(remembered(f).length,2);assert.equal('username' in remembered(f)[1],false);
  } finally {f.dispose()}
});
test('step 2 waits until Vault has the typed step 1',async()=>{
  const f=fixture();try {
    let release;f.setNative(r=>r.action==='remember-username'?new Promise(resolve=>{release=()=>resolve({status:'remembered'});}):null);
    f.send({action:'remember-step1-username',username:'ann@example.com'});await tick();
    const automatic=f.send({action:'automatic-login'}),{token}=await f.send({action:'open-inline',mode:'login',field:'password'});
    f.connect(token).send({action:'load'});await tick();
    assert.deepEqual(f.requests.map(r=>r.action),['remember-username']);
    release();await automatic;await tick();
    assert.ok(f.requests.some(r=>r.action==='continue'));assert.ok(f.requests.some(r=>r.action==='list'));
  } finally {f.dispose()}
});
test('Show all takes the full offer before the narrowed one goes, with rows and without',async()=>{
  for(const ids of [['one'],[]]) {
    const f=await listing('',{field:'password'});try {
      const lists=()=>f.requests.filter(r=>r.action==='list').map(r=>[r.field,r.showAll]);
      f.port.send({action:'show-all'});await tick();assert.deepEqual(lists(),[['password',undefined]],'nothing is narrowed yet');
      const first=f.lists[0].reply(ids,{narrowed:true,totalCount:3});await tick();
      assert.equal(f.shown()[0].narrowed,true);assert.equal(f.shown()[0].totalCount,3);
      f.port.send({action:'show-all'});f.port.send({action:'show-all'});await tick();
      assert.deepEqual(lists(),[['password',undefined],['password',true]]);assert.equal(f.lists[1].allowUnlock,false);
      assert.deepEqual([...f.held],[first],'the narrowed offer keeps an unused unlock alive');
      f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[],'the narrowed rows are withdrawn');
      const second=f.lists[1].reply(['one','two','three'],{narrowed:false});await tick();
      assert.deepEqual([...f.held],[second]);assert.equal(f.relocked(),false);
      assert.equal('narrowed' in f.shown()[1],false);assert.equal('filterUpdate' in f.shown()[1],false,'settles in full');assert.equal(f.shown()[1].suggestions.length,3);
      f.port.send({action:'show-all'});await tick();assert.equal(f.lists.length,2);
    } finally {f.dispose()}
  }
  const f=await listing('',{field:'password'});try {
    f.lists[0].reply(['one'],{narrowed:true,totalCount:3});await tick();f.setVisible(false);
    f.port.send({action:'show-all'});await tick();assert.equal(f.lists.length,1);assert.equal(f.replies.at(-1).status,'error');
  } finally {f.dispose()}
  const g=await listing();try {
    g.lists[0].reply(['one'],{narrowed:true});await tick();assert.equal(g.requests.find(r=>r.action==='list').field,'username');
    assert.equal('narrowed' in g.shown()[0],false,'only a password picker is narrowed');g.port.send({action:'show-all'});await tick();assert.equal(g.lists.length,1);
  } finally {g.dispose()}
});

test('leaving the origin ends step 1 in Vault, typed or picked, also after the background page stopped',async()=>{
  const starts={typed:f=>f.send({action:'remember-step1-username',username:'ann@example.com'}),
    async picked(f){const {token}=await f.send({action:'open-inline',mode:'login',field:'username'}),port=f.connect(token);
      port.send({action:'load'});await tick();port.send({action:'select',itemID:'second'});await tick();assert.equal(f.requests.find(r=>r.action==='commit').stage,'username');}};
  for(const [name,start] of Object.entries(starts))for(const stopped of [false,true])for(const away of ['https://laravel.com/docs','https://id.laravel.com:8443/','http://id.laravel.com/']) {
    const f=fixture();try {
      const ends=()=>f.requests.filter(r=>r.action==='remember-username'&&!('username' in r));
      await start(f);const [mark]=Object.values(f.stored);
      assert.deepEqual(Object.keys(mark),['tabId','document','url','state']);assert.equal(mark.url,'https://id.laravel.com/');
      assert.equal(JSON.stringify(f.stored).includes('ann'),false,'never for whom');
      if(stopped)f.restart();
      f.visit('https://id.laravel.com/password');f.visit('https://id.laravel.com/password',{change:{title:'Public'}});f.visit('https://other.example/',{id:8});
      await tick();assert.equal(ends().length,0,'same origin and other tabs');
      f.visit(away);f.visit('https://id.laravel.com/login');
      // The user is back at once: the list still waits until Vault has forgotten.
      const {token}=await f.send({action:'open-inline',mode:'login',field:'password'}),port=f.connect(token);port.send({action:'load'});await tick();
      assert.equal(ends().length,1,`${name}, ${away}`);assert.deepEqual([ends()[0].tab,ends()[0].url],[7,'https://id.laravel.com/']);
      assert.ok(f.requests.indexOf(ends()[0])<f.requests.findLastIndex(r=>r.action==='list'));
      assert.deepEqual(f.stored,{});f.visit(away);f.closeTab(7);await tick();assert.equal(ends().length,1,'once');
    } finally {f.dispose()}
  }
});

test('a login the tab left stays marked until Vault confirms that it forgot, and step 2 waits for that',async()=>{
  for(const failure of ['transport','error'])for(const stopped of [false,true]) {
    const f=fixture();try {
      const ends=()=>f.requests.filter(r=>r.action==='remember-username'&&!('username' in r)).length;
      await f.send({action:'remember-step1-username',username:'ann@example.com'});
      let down=true;f.setNative(r=>{if(!down||r.action!=='remember-username')return null;if(failure==='transport')throw new Error('test transport failure');return {status:'error'};});
      f.visit('https://laravel.com/docs');await tick();assert.equal(ends(),1);assert.equal(Object.values(f.stored)[0].state,'left');
      if(stopped)f.restart();
      f.visit('https://id.laravel.com/password');await tick();
      // Vault may still have the old account: neither a list nor a password for it.
      const {token}=await f.send({action:'open-inline',mode:'login',field:'password'}),port=f.connect(token);port.send({action:'load'});await tick();
      assert.equal(f.requests.some(r=>r.action==='list'),false);assert.equal(f.replies.at(-1).status,'error');
      assert.equal((await f.send({action:'automatic-login'})).filled,undefined);assert.equal(f.requests.some(r=>r.action==='continue'),false);
      down=false;port.send({action:'load'});await tick();
      const forgot=f.requests.findLastIndex(r=>r.action==='remember-username'),list=f.requests.findIndex(r=>r.action==='list');
      assert.ok(forgot>=0&&forgot<list);assert.deepEqual(f.stored,{});assert.equal(f.replies.at(-1).status,'suggestions');
    } finally {f.dispose()}
  }
  // Vault is not running, so it has nothing to forget. A new step 1 replaces the old mark.
  const f=fixture();try {
    await f.send({action:'remember-step1-username',username:'ann@example.com'});f.setNative(r=>r.action==='remember-username'&&!('username' in r)?{status:'locked'}:null);
    f.visit('https://laravel.com/docs');await tick();assert.deepEqual(f.stored,{});
    f.setNative(r=>r.action==='remember-username'&&!('username' in r)?{status:'error'}:null);f.visit('https://id.laravel.com/login');
    await f.send({action:'remember-step1-username',username:'ann@example.com'});f.visit('https://laravel.com/docs');await tick();
    f.visit('https://id.laravel.com/login');await f.send({action:'remember-step1-username',username:'ben@example.com'});
    assert.equal(Object.values(f.stored)[0].state,'known');const before=f.requests.length;f.visit('https://id.laravel.com/password');await tick();assert.equal(f.requests.length,before);
  } finally {f.dispose()}
});
test('a pick whose page leaves the site around the commit is forgotten after it',async()=>{
  for(const when of ['before','during']) {
    const f=fixture();try {
      f.setNative(r=>{if(r.action==='commit'&&when==='during')f.visit('https://sso.example/');return null;});
      const {token}=await f.send({action:'open-inline',mode:'login',field:'username'}),port=f.connect(token);port.send({action:'load'});await tick();
      if(when==='before'){const send=f.injections.push.bind(f.injections);f.injections.push=args=>{if(args[1]==='login')queueMicrotask(()=>f.visit('https://sso.example/'));return send(args);};}
      port.send({action:'select',itemID:'second'});await tick();
      const commit=f.requests.findIndex(r=>r.action==='commit'),forget=f.requests.findLastIndex(r=>r.action==='remember-username'&&!('username' in r));
      assert.ok(commit>=0&&forget>commit,when);assert.deepEqual(f.stored,{});
    } finally {f.dispose()}
  }
});

test('a login that Vault did not confirm ends the one before it, typed or picked, before anything is asked for',async()=>{
  // Vault as far as this goes: one step 1 per tab, a pick or a typed name.
  const vault=()=>{const state={now:null,down:false};return {state,answer(r){
    if(r.action==='remember-username'){
      if(state.down&&r.username){if(state.down==='transport')throw new Error('test transport failure');return {status:'error'};}
      state.now=r.username||null;return {status:r.username?'remembered':'forgotten'};}
    if(r.action==='commit'){if(state.down)return {status:'error'};state.now='pick';return {status:'committed'};}
    if(r.action==='continue')return state.now==='pick'?{status:'ok',token:'receipt',itemID:'second',credential:{mode:r.mode,password:'public-password'}}:{status:'none'};
    if(r.action==='list')return {status:'suggestions',token:'offer',narrowed:state.now!==null,totalCount:3,suggestions:[{id:'second',name:state.now??'all',username:'public'}]};
    return null;}};};
  const type=(f,username)=>f.send({action:'remember-step1-username',username});
  const pick=async f=>{const {token}=await f.send({action:'open-inline',mode:'login',field:'username'}),port=f.connect(token);port.send({action:'load'});await tick();port.send({action:'select',itemID:'second'});await tick();};
  const passwords=async f=>{const {token}=await f.send({action:'open-inline',mode:'login',field:'password'}),port=f.connect(token);port.send({action:'load'});await tick();return f.replies.at(-1);};
  await Promise.all(['typed','picked'].flatMap(before=>['error','transport'].flatMap(down=>[false,true].map(async stopped=>{
    const f=fixture(),v=vault(),name=`${before}, ${down}, stopped=${stopped}`;f.setNative(r=>v.answer(r));try {
      if(before==='typed')await type(f,'ann@example.com');else await pick(f);
      assert.equal(v.state.now,before==='typed'?'ann@example.com':'pick',name);assert.equal(Object.values(f.stored)[0].state,'known');
      v.state.down=down;await type(f,'ben@example.com');
      assert.equal(Object.values(f.stored)[0].state,'begun',name);assert.equal(/ann|ben/.test(JSON.stringify(f.stored)),false,'no name outside Vault');
      if(stopped)f.restart();
      f.setOutcome({filled:true,loginStage:'password'});assert.equal((await f.send({action:'automatic-login'})).filled,false,name);f.setOutcome(null);
      const all=await passwords(f);assert.equal(all.status,'suggestions',name);assert.equal('narrowed' in all,false,name);assert.equal(all.suggestions[0].name,'all',name);
      const forgot=f.requests.findIndex(r=>r.action==='remember-username'&&r.username==='');
      assert.ok(forgot>=0&&forgot<f.requests.findIndex((r,i)=>i>forgot&&['continue','list'].includes(r.action)),name);
      assert.deepEqual(f.stored,{});
      // A replacement that arrives still narrows.
      v.state.down=false;await type(f,'ann@example.com');await type(f,'ben@example.com');const next=await passwords(f);
      assert.equal(next.narrowed,true,name);assert.equal(next.suggestions[0].name,'ben@example.com',name);
    } finally {f.dispose()}
  }))));
  // While Vault cannot be reached at all, nothing is listed. A failed pick ends the login before it too.
  const f=fixture(),v=vault();let away=false;f.setNative(r=>{if(away)throw new Error('test transport failure');return v.answer(r);});try {
    await type(f,'ann@example.com');away=true;await type(f,'ben@example.com');assert.equal((await passwords(f)).status,'error');assert.equal(f.requests.some(r=>r.action==='list'),false);
    away=false;assert.equal('narrowed' in await passwords(f),false);
    await type(f,'ann@example.com');v.state.down='error';await pick(f);v.state.down=false;await tick();assert.equal('narrowed' in await passwords(f),false,'failed pick');
  } finally {f.dispose()}
});
