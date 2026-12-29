import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';

// `store` is Safari's session storage: it outlives an unloaded background script.
function fixture(store={}) {
  const tab = {id: 7, active: true, url: 'https://id.laravel.com/login'};
  let documentID = 'public-document', onMessage, onConnect, nativeStatus = 'suggestions', nativeFails = false, poll, updated, removed, onNative, visible = true, outcome = null, silent = false;
  const requests = [], injections = [], replies = [], refreshed = [], messages = [], timers = new Set();
  const api = {
    storage: {session: {async get(key){return {[key]:store[key]};},async set(values){Object.assign(store,values);},async remove(key){delete store[key];}}},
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
    tabs: {get:async()=>({...tab}),sendMessage:async(id,m)=>{messages.push(m);return {visible}},onRemoved:{addListener:f=>removed=f},onUpdated:{addListener:f=>updated=f}},
    scripting:{async executeScript({func,args,files,target}) {
      if (files) {refreshed.push({files,target});return [];}
      if (!args) return [{result:{document:documentID,url:tab.url,visible:true}}];
      injections.push(args);
      if (args[1].startsWith('inspect')) return [{result:{mode:args[1].includes('code')?'code':'login'}}];
      if (silent) return [{result:null}];
      if (outcome) return [{result:outcome}];
      return [{result:args[1]==='submit-login'?{submitted:true}:{filled:true,loginStage:'username',canSubmit:true}}];
    }}
  };
  const context = {browser:api,URL,TextEncoder,TextDecoder,crypto:webcrypto,Date,console,
    setTimeout(fn,ms){const id=setTimeout(fn,ms);id.unref();timers.add(id);return id},clearTimeout,
    setInterval(fn){poll=fn;return 1},clearInterval(){}};
  vm.runInNewContext(fs.readFileSync(new URL('../../SafariExtension/background.js',import.meta.url),'utf8'),context);
  const sender = () => ({tab:{id:7},frameId:0,url:tab.url});
  const send = (m,s=sender()) => new Promise(resolve=>{onMessage({documentID,contentVersion:'fixture',...m},s,resolve)});
  function connect(token, changes={}) {
    let message, disconnect, disconnected=false;
    const port={name:`vault-inline:${token}`,sender:{tab:{id:7},frameId:1,url:`safari-web-extension://vault/picker.html#${token}`,...changes},
      postMessage:r=>replies.push(r),disconnect(){disconnected=true},onMessage:{addListener:f=>message=f},onDisconnect:{addListener:f=>{disconnect=f}}};
    onConnect(port);return {send:m=>message?.(m),drop:()=>disconnect(),disconnected:()=>disconnected};
  }
  return {tab,store,requests,injections,replies,refreshed,messages,send,connect,setDocument:v=>documentID=v,setStatus:v=>nativeStatus=v,
    setNativeFailure:v=>nativeFails=v,setNative:f=>onNative=f,setVisible:v=>visible=v,setOutcome:v=>outcome=v,setSilent:v=>silent=v,poll:()=>poll(),updated:(...args)=>updated(...args),removed:id=>removed(id),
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

// Step 1 of a multi-step login (security-review/70). Only Vault's memory keeps the username.
const stepOne=(f,extra={},from)=>f.send({action:'remember-step1-username',username:'person@example.com',time:Date.now(),...extra},from);
const remembered=f=>f.requests.filter(r=>r.action==='remember-username').map(r=>r.username);
test('a submitted step-1 username goes to Vault once, also when its document is already gone',async()=>{
  const f=fixture();try {
    const from={tab:{id:7},frameId:0,url:f.tab.url};f.setDocument('landing');f.tab.url='https://id.laravel.com/password';
    await stepOne(f,{documentID:'public-document'},from);await tick();
    const request=f.requests[0];assert.deepEqual([request.action,request.username,request.tab,request.document,request.url,request.allowUnlock],
      ['remember-username','person@example.com',7,'public-document',f.tab.url,false]);assert.equal(f.requests.length,1);
  } finally {f.dispose()}
});
test('child frames, other origins, old scripts and invalid names never reach Vault',async()=>{
  const f=fixture();try {
    for(const from of [{tab:{id:7},frameId:1,url:f.tab.url},{tab:{},frameId:0,url:f.tab.url},{tab:{id:7},frameId:0,url:'https://forge.laravel.com'},{tab:{id:7},frameId:0,url:'http://id.laravel.com'},{tab:{id:7},frameId:0}])await stepOne(f,{},from);
    for(const extra of [{username:''},{username:'  '},{username:'é'.repeat(129)},{username:{}},{contentVersion:'old'},{documentID:undefined},{time:undefined},{time:NaN},{time:Date.now()-300000}])await stepOne(f,extra);
    await tick();assert.equal(f.requests.length,0);
  } finally {f.dispose()}
});
test('closing the tab or leaving the origin forgets the step-1 username; the same origin keeps it',async()=>{
  for(const how of ['close','origin','unknown']) {
    const f=fixture();try {
      await stepOne(f);f.updated(7,{status:'loading'},{url:f.tab.url});f.updated(7,{url:'https://id.laravel.com/password'},{});f.updated(7,{title:'x'},{url:'https://forge.laravel.com'});f.updated(8,{status:'loading'},{});await tick();
      assert.deepEqual(remembered(f),['person@example.com'],how);
      if(how==='close')f.removed(7);if(how==='origin')f.updated(7,{url:'https://forge.laravel.com/'},{});if(how==='unknown')f.updated(7,{status:'loading'},{});
      await tick();assert.deepEqual(remembered(f),['person@example.com',undefined],how);assert.equal(f.requests.at(-1).url,'https://id.laravel.com');assert.deepEqual(f.store,{});
      f.removed(7);await tick();assert.equal(remembered(f).length,2);
    } finally {f.dispose()}
  }
});
test('a password list waits for the step-1 username and names its field',async()=>{
  const f=await listing('',{field:'password',load:false});try {
    await stepOne(f);f.port.send({action:'load'});await tick();
    assert.deepEqual(f.requests.map(r=>r.action),['remember-username','list']);assert.equal(f.requests[1].field,'password');assert.equal('showAll' in f.requests[1],false);
  } finally {f.dispose()}
  const g=await listing();try {assert.equal(g.requests[0].field,'username');} finally {g.dispose()}
});
test('Show all takes the new offer before the narrowed one goes, so an unused unlock survives',async()=>{
  for(const ids of [['one'],[]]) {
    const f=await listing('',{field:'password'});try {
      const first=f.lists[0].reply(ids,{narrowed:true,totalCount:2});await tick();
      assert.equal(f.shown()[0].narrowed,true);assert.equal(f.shown()[0].totalCount,2);
      f.port.send({action:'show-all'});f.port.send({action:'show-all'});await tick();
      assert.equal(f.lists.length,2);assert.equal(f.requests.filter(r=>r.action==='list')[1].showAll,true);assert.equal(f.lists[1].allowUnlock,false);
      f.port.send({action:'select',itemID:'one'});await tick();assert.deepEqual(f.selects(),[],'the narrowed rows are gone');
      assert.deepEqual([...f.held],[first]);const second=f.lists[1].reply(['one','two'],{narrowed:false});await tick();
      assert.deepEqual([...f.held],[second]);assert.equal(f.relocked(),false);
      assert.equal('narrowed' in f.shown()[1],false);assert.equal('filterUpdate' in f.shown()[1],false);
      f.port.send({action:'show-all'});await tick();assert.equal(f.lists.length,2);
      f.port.send({action:'select',itemID:'two'});await tick();assert.deepEqual(f.selects(),[[second,'two']]);
    } finally {f.dispose()}
  }
});
test('Show all is refused on a covered picker and on lists that are not narrowed',async()=>{
  const f=await listing('',{field:'password'});try {
    f.port.send({action:'show-all'});f.lists[0].reply(['one'],{narrowed:true,totalCount:2});await tick();assert.equal(f.lists.length,1);
    f.setVisible(false);f.port.send({action:'show-all'});await tick();assert.equal(f.lists.length,1);assert.equal(f.replies.at(-1).status,'error');
  } finally {f.dispose()}
  const g=await listing();try {
    g.lists[0].reply(['one'],{narrowed:true});await tick();assert.equal('narrowed' in g.shown()[0],false);
    g.port.send({action:'show-all'});await tick();assert.equal(g.lists.length,1);
  } finally {g.dispose()}
});
// The background script is unloaded and starts again; Vault and Safari's session storage live on.
for(const how of ['close','origin'])test(`a restarted background still forgets the step-1 username (${how})`,async()=>{
  const f=fixture(),submitted=Date.now();let g;try {
    await stepOne(f,{time:submitted});await tick();assert.equal(f.requests[0].time,submitted);
    assert.deepEqual(JSON.parse(JSON.stringify(f.store)),{'vault-step1:7':{origin:'https://id.laravel.com',document:'public-document',time:submitted}},'the username is never stored');
    g=fixture(f.store);g.updated(7,{status:'loading'},{url:f.tab.url});g.updated(7,{url:'https://id.laravel.com/password'},{});g.updated(8,{url:'https://forge.laravel.com'},{});g.removed(8);await tick();
    assert.equal(g.requests.length,0,'the same origin, and other tabs, keep it');
    if(how==='close')g.removed(7);else g.updated(7,{url:'https://forge.laravel.com/'},{});await tick();
    assert.deepEqual(g.requests.map(r=>[r.action,r.username,r.tab,r.url]),[['remember-username',undefined,7,'https://id.laravel.com']]);assert.deepEqual(f.store,{});
    g.removed(7);await tick();assert.equal(g.requests.length,1);
  } finally {f.dispose();g?.dispose()}
});
test('an entry that Vault has already let expire is dropped without a request',async()=>{
  const g=fixture({'vault-step1:7':{origin:'https://id.laravel.com',document:'public-document',time:Date.now()-300000}});try {
    g.removed(7);await tick();assert.equal(g.requests.length,0);assert.deepEqual(g.store,{});
  } finally {g.dispose()}
});
test('a password picker that replaces an open username picker narrows, shows all, and keeps an unused unlock',async()=>{
  const f=await listing('pub');try {
    const first=f.lists[0].reply(['public','public-two']);await tick();
    await f.invalidate({edit:1});await stepOne(f,{username:'public'});
    const {token}=await f.send({action:'open-inline',mode:'login',field:'password',replaces:f.token});f.port.drop();
    const port=f.connect(token);port.send({action:'load'});await tick();
    assert.deepEqual([...f.held],[first],'held until the next list');assert.equal(f.relocked(),false);
    f.port.send({action:'select',itemID:'public'});await tick();assert.deepEqual(f.selects(),[],'the username rows are withdrawn');
    const list=f.requests.filter(r=>r.action==='list').at(-1);assert.deepEqual([list.field,list.query],['password',undefined]);
    assert.ok(f.requests.findIndex(r=>r.action==='remember-username')<f.requests.indexOf(list));
    const second=f.lists[1].reply(['public'],{narrowed:true,totalCount:2});await tick();assert.deepEqual([...f.held],[second]);assert.equal(f.shown().at(-1).narrowed,true);
    port.send({action:'show-all'});await tick();const third=f.lists[2].reply(['public','public-two'],{narrowed:false});await tick();
    assert.deepEqual([...f.held],[third]);assert.equal(f.relocked(),false);assert.equal(f.shown().at(-1).suggestions.length,2);
    await f.send({action:'close-inline',token});await tick();assert.equal(f.held.size,0);
  } finally {f.dispose()}
});
test('an offer is handed over only to its own document, and not kept when no picker opens',async()=>{
  for(const [extra,from,left] of [[{},{tab:{id:8},frameId:0},1],[{},{tab:{id:7},frameId:3},1],[{documentID:'other'},undefined,1],[{contentVersion:'old'},undefined,0],[{mode:'code'},undefined,0]]) {
    const f=await listing();try {
      f.lists[0].reply(['one']);await tick();
      await f.send({action:'open-inline',mode:'login',field:'password',replaces:f.token,...extra},from&&{url:f.tab.url,...from});await tick();
      assert.equal(f.held.size,left,JSON.stringify([extra,from]));
    } finally {f.dispose()}
  }
});

// The automatic password step (security-review/71). `continues` is what Vault answers, once.
function automaticStep(outcome, continues = {status:'ok',token:'receipt',itemID:'second',credential:{mode:'login',username:'public',password:'public-password'}}) {
  const f=fixture();let committed=false;f.setOutcome(outcome);
  f.setNative(r=>{if(r.action==='commit'){committed=true;return {status:'committed'};}
    if(r.action==='continue')return committed?{status:'none'}:structuredClone(continues);});
  f.actions=()=>f.requests.map(r=>r.action==='commit'?`commit ${r.stage}`:r.action);
  return f;
}
test('a verified step-2 password fills, commits before submission, and is not sent again',async()=>{
  const f=automaticStep({filled:true,loginStage:'password',canSubmit:true});try {
    await f.send({action:'remember-step1-username',username:'public',time:Date.now()});
    assert.equal((await f.send({action:'automatic-login'})).filled,true);
    assert.deepEqual(f.actions(),['remember-username','continue','commit password']);
    assert.equal(f.requests[1].allowUnlock,false);
    const [fill,submit]=f.injections.filter(args=>!args[1].startsWith('inspect'));
    assert.equal(fill[4].automaticPassword,true);assert.equal(submit[1],'submit-login');
    // The wrong password: the same document asks no more, a new one gets nothing.
    assert.equal((await f.send({action:'automatic-login'})).filled,false);assert.equal(f.requests.length,3);
    f.setDocument('after-reload');assert.equal((await f.send({action:'automatic-login'})).filled,false);
    assert.equal(f.injections.filter(args=>args[1]==='login').length,1);
    // A new first step may continue in the same document.
    f.setDocument('public-document');await f.send({action:'remember-step1-username',username:'public',time:Date.now()});
    const before=f.requests.length;await f.send({action:'automatic-login'});assert.deepEqual(f.actions().slice(before).at(-1),'continue');
  } finally {f.dispose()}
});
test('a locked, missing or refused step-2 login fills nothing and sends no message',async()=>{
  for(const status of ['locked','none']) {
    const f=automaticStep({filled:true},{status});try {
      assert.equal((await f.send({action:'automatic-login'})).filled,false);assert.deepEqual(f.actions(),['continue']);
      assert.equal(f.injections.some(args=>args[1]==='login'),false);assert.equal(f.messages.length,0);
    } finally {f.dispose()}
  }
  const f=automaticStep({error:'This page is for a different account. Choose a login.'});try {
    assert.equal((await f.send({action:'automatic-login'})).filled,false);await tick();
    assert.deepEqual(f.actions(),['continue','cancel']);assert.equal(f.messages.length,0);
    assert.equal(f.injections.some(args=>args[1]==='submit-login'),false);
  } finally {f.dispose()}
});
test('a page that had the password and then failed uses the first step up',async()=>{
  const f=automaticStep({error:'The form changed.',delivered:true});try {
    await f.send({action:'automatic-login'});assert.deepEqual(f.actions(),['continue','commit password']);
    f.setDocument('after-reload');await f.send({action:'automatic-login'});
    assert.equal(f.injections.filter(args=>args[1]==='login').length,1);
  } finally {f.dispose()}
});

// A broker that keeps the first step until a commit reaches it, as the real one does.
function firstStepBroker(f,{lost=()=>false}={}) {
  const broker={step:null,recent:false,continued:0};
  f.setNative(r=>{
    if(r.action==='commit'){if(lost(r))throw new Error('Could not reach Vault.');broker.step=r.stage==='username'?'pick':null;broker.recent=true;return {status:'committed'};}
    if(r.action==='remember-username'){if(lost(r))throw new Error('Could not reach Vault.');broker.step='typed';broker.recent=false;return {status:'remembered'};}
    if(r.action==='continue'&&r.mode==='code')return broker.recent&&!broker.step?{status:'ok',token:'receipt',itemID:'second',credential:{mode:'code',code:'123456',expiresAt:Date.now()+30000}}:{status:'none'};
    if(r.action==='continue'){if(!broker.step)return {status:'none'};broker.continued++;return {status:'ok',token:'receipt',itemID:'second',credential:{mode:'login',username:'public',password:'public-password'}};}
  });
  return broker;
}
const typeStepOne=f=>f.send({action:'remember-step1-username',username:'public',time:Date.now()});
async function pickStepOne(f) {
  f.setOutcome({filled:true,loginStage:'username'});
  const {token}=await f.send({action:'open-inline',mode:'login',field:'username'}),port=f.connect(token);
  port.send({action:'load'});await tick();port.send({action:'select',itemID:'second'});await tick();
}
const injected=f=>f.injections.filter(args=>args[1]==='login').length;
test('a password whose commit never reaches Vault is not sent again without a new first step',async()=>{
  for(const [name,start] of [['typed',typeStepOne],['picked',pickStepOne]]) for(const outcome of [{filled:true,loginStage:'password',canSubmit:true},{error:'The form changed.',delivered:true},'silent']) {
    let failing=false;const f=fixture(),broker=firstStepBroker(f,{lost:r=>failing&&r.action==='commit'});let g;try {
      await start(f);await tick();assert.equal(broker.step,name==='typed'?'typed':'pick');const before=injected(f);
      failing=true;f.setOutcome(outcome==='silent'?null:outcome);if(outcome==='silent')f.setSilent(true);
      assert.notEqual((await f.send({action:'automatic-login'})).filled,true);assert.equal(injected(f),before+1);
      assert.ok(broker.step,'Vault still has the first step');assert.equal(f.injections.some(args=>args[1]==='submit-login'),false);
      // A redraw in the same document, a reload, and a background script that Safari unloaded.
      failing=false;f.setSilent(false);f.setOutcome({filled:true,loginStage:'password',canSubmit:true});
      assert.equal((await f.send({action:'automatic-login'})).filled,false);
      f.setDocument('after-reload');f.updated(7,{status:'loading'},{url:f.tab.url});assert.equal((await f.send({action:'automatic-login'})).filled,false);
      assert.equal(injected(f),before+1,name);
      g=fixture(f.store);const again=firstStepBroker(g);again.step=broker.step;g.setOutcome({filled:true,loginStage:'password',canSubmit:true});
      assert.equal((await g.send({action:'automatic-login'})).filled,false);assert.equal(injected(g),0);
      // Only the user's new first step permits another one.
      await typeStepOne(g);assert.equal((await g.send({action:'automatic-login'})).filled,true);assert.equal(injected(g),1);
      assert.equal((await g.send({action:'automatic-code'})).filled,true,'the code step follows a committed password');
    } finally {f.dispose();g?.dispose()}
  }
});
test('a new first step that does not reach Vault renews nothing',async()=>{
  let failing=false;const f=fixture(),broker=firstStepBroker(f,{lost:()=>failing});try {
    await typeStepOne(f);await tick();failing=true;f.setOutcome({filled:true,loginStage:'password'});await f.send({action:'automatic-login'});assert.equal(injected(f),1);
    await typeStepOne(f);await tick();failing=false;f.setDocument('after-reload');
    assert.equal(broker.step,'typed');assert.equal((await f.send({action:'automatic-login'})).filled,false);assert.equal(injected(f),1);
  } finally {f.dispose()}
});
test('a refusal before the password keeps the first step, and a password the user picked uses it up',async()=>{
  const f=fixture(),broker=firstStepBroker(f);try {
    await typeStepOne(f);f.setOutcome({error:'This page is for a different account. Choose a login.'});
    assert.equal((await f.send({action:'automatic-login'})).filled,false);assert.equal(broker.step,'typed');
    f.setDocument('account-shown');f.setOutcome({filled:true,loginStage:'password'});assert.equal((await f.send({action:'automatic-login'})).filled,true);assert.equal(broker.step,null);
  } finally {f.dispose()}
  const g=fixture(),kept=firstStepBroker(g,{lost:r=>r.action==='commit'});try {
    await typeStepOne(g);g.setOutcome({filled:true,loginStage:'password'});
    const {token}=await g.send({action:'open-inline',mode:'login',field:'password'}),port=g.connect(token);
    port.send({action:'load'});await tick();port.send({action:'select',itemID:'second'});await tick();assert.equal(injected(g),1);
    g.setDocument('after-reload');assert.equal(kept.step,'typed');assert.equal((await g.send({action:'automatic-login'})).filled,false);assert.equal(injected(g),1);
  } finally {g.dispose()}
});
