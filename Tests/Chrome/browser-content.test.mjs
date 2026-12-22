import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
const source=(await Promise.all(['form-policy.js','browser-content.js'].map(file =>
  fs.readFile(new URL('../../ChromeExtension/'+file,import.meta.url),'utf8')))).join('\n');
class Input {}
function fixture(){
 const sent=[],listeners={};
 class Form {
   constructor(fields) {
     this.descendants=fields;
     this.elements=fields;
     for (const field of fields) field.form=this;
     this.action='https://example.com/login';
     this.method='post';
   }
   querySelectorAll(){return this.descendants;}
 }
 const window={};window.top=window;
 const scope={window,location:{protocol:'https:',origin:'https://example.com',href:'https://example.com/login'},URL,Date,performance,innerHeight:800,innerWidth:1000,HTMLFormElement:Form,HTMLInputElement:Input,
 chrome:{runtime:{onMessage:{addListener(){},removeListener(){}},getManifest:()=>({version:'test'}),sendMessage:async m=>{sent.push(m);return {};}}},
 getComputedStyle:i=>({display:'block',visibility:i.hidden?'hidden':'visible',opacity:'1'}),
 addEventListener(n,f){listeners[n]=f;},removeEventListener(n){delete listeners[n];},document:{visibilityState:"visible",addEventListener(n,f){listeners[n]=f;},removeEventListener(n){delete listeners[n];}}};
 vm.runInNewContext(source,scope);
 return {sent,Form,listeners,submit:(form,trusted=true,submitter=null)=>{listeners.pointerdown({isTrusted:trusted,type:"pointerdown"});listeners.submit({target:form,isTrusted:trusted,submitter});}};
}
const input=(type,value,autocomplete='')=>Object.assign(new Input(),{type,value,autocomplete,name:'',id:'',getClientRects:()=>[{}],getBoundingClientRect:()=>({width:200,height:40,top:20,left:20,bottom:60,right:220})});
test('a bfcache restore reattaches the isolated bridge', () => {
 const f = fixture();
 f.listeners.pagehide({persisted: true});
 assert.equal(f.listeners.message, undefined);
 f.listeners.pageshow({persisted: true});
 assert.equal(typeof f.listeners.message, "function");
 f.submit(new f.Form([input("email", "public"), input("password", "fixture")]));
 assert.equal(f.sent.length, 1);
});

test('collects only submitted visible same-origin POST credentials, never typing',()=>{
 const f=fixture(),form=new f.Form([input('email','public@example.com'),input('password','public-fixture')]);
 assert.equal(f.sent.length,0);f.submit(form);assert.equal(f.sent.length,1);assert.equal(f.sent[0].password,'public-fixture');
 f.submit(form);assert.equal(f.sent.length,1);
});
test('password change saves matching new password instead of old password',()=>{
 const f=fixture();f.submit(new f.Form([input('text','public','username'),input('password','old','current-password'),input('password','new','new-password'),input('password','new','new-password')]));
 assert.equal(f.sent[0].password,'new');
});
test('rejects ambiguous, hidden, cross-origin and GET submissions',()=>{
 for(const variant of ['ambiguous','hidden','cross-origin','get','oversized','confirmation']){
 const f=fixture(),fields=[input('email','public'),input('password','fixture')],form=new f.Form(fields);
 if(variant==='ambiguous')fields.push(Object.assign(input('email','other'),{form}));if(variant==='hidden')fields[1].hidden=true;
 if(variant==='cross-origin')form.action='https://evil.invalid/login';if(variant==='get')form.method='get';
 if(variant==='oversized')fields[1].value='x'.repeat(4097);if(variant==='confirmation')fields.push(Object.assign(input('password','different'),{form}));
 f.submit(form);assert.equal(f.sent.length,0,variant);}
});

test("synthetic submission cannot request unlock or save",()=>{const f=fixture();f.submit(new f.Form([input("email","public"),input("password","fixture")]),false);assert.equal(f.sent.length,0);});

test('capture follows form ownership for external inputs and descendants owned by another form', () => {
  const f = fixture();
  const account = input('email', 'public@example.com'), password = input('password', 'public-password');
  const login = new f.Form([account, password]);
  login.id = 'login';
  account.getAttribute = password.getAttribute = name => name === 'form' ? login.id : null;
  const other = new f.Form([input('email', 'other@example.com'), input('password', 'other-password')]);
  login.descendants = other.elements;
  f.submit(login);
  assert.equal(f.sent.length, 1);
  assert.equal(f.sent[0].username, account.value);
  assert.equal(f.sent[0].password, password.value);
});

test('capture ignores a descendant password associated with a different form', () => {
  const f = fixture(), user = input('email', 'public@example.com');
  const form = new f.Form([user]), other = new f.Form([input('password', 'other-password')]);
  form.descendants = [user, ...other.elements];
  f.submit(form);
  assert.equal(f.sent.length, 0);
});

test('capture uses the shared POST policy for form and submitter destinations', () => {
  for (const [action, attrs, allowed] of [
    ['/login', {formaction: '/continue', formmethod: 'POST'}, true],
    ['https://user@example.com/login', {}, false],
    ['/login', {formaction: 'https://other.invalid/'}, false],
    ['/login', {formaction: 'http://example.com/'}, false],
    ['/login', {formmethod: 'get'}, false],
    ['/login', {formmethod: 'invalid'}, false],
    ["javascript:throw new Error('React form unexpectedly submitted.')", {}, true],
    ["javascript:throw new Error('React form unexpectedly submitted.')", {formmethod: 'get'}, false]
  ]) {
    const f = fixture(), form = new f.Form([input('email', 'public'), input('password', 'public-password')]);
    form.action = action;
    f.submit(form, true, {form, getAttribute: name => attrs[name] ?? null, formAction: attrs.formaction});
    assert.equal(f.sent.length, Number(allowed), JSON.stringify([action, attrs]));
  }
});
