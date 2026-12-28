import test from "node:test";
import assert from "node:assert/strict";
import {pageFields} from "../../ChromeExtension/fields.js";
const reactAction="javascript:throw new Error('React form unexpectedly submitted.')";
const credential={mode:"login",username:"public@example.com",password:"public-password"};
function page(stage="password",action=reactAction) {
  const href=`https://example.com/${stage}`;
  class Form {
    constructor(){this.action=action;this.methodValue="post";this.attrs={method:"post"};this.target="";this.isConnected=true;this.valid=true;this.submits=0;}
    get method(){return this.methodValue;}
    set method(value){this.methodValue=value;this.attrs.method=value;}
    getAttribute(name){return this.attrs[name]??null;}
    querySelectorAll(){return buttons;}
    checkValidity(){return this.valid;}
    requestSubmit(button){this.submits++;this.submittedWith=button;}
  }
  class Input {
    constructor(values){Object.assign(this,{type:"text",name:"",id:"",autocomplete:"",maxLength:-1,disabled:false,readOnly:false,isConnected:true,stored:"",events:[]},values);}
    getClientRects(){return [{}];}
    dispatchEvent(event){this.events.push(event.type);}
    set value(value){this.stored=value;}
    get value(){return this.stored;}
  }
  const form=new Form();
  const username=new Input({form,type:"email",autocomplete:"username",readOnly:stage==="password",stored:stage==="password"?credential.username:""});
  const password=new Input({form,type:"password",autocomplete:"current-password"});
  const inputs=stage==="password"?[username,password]:[username];
  const button={form,type:"submit",disabled:false,isConnected:true,attrs:{},getClientRects:()=>[{}],getAttribute(name){return this.attrs[name]??null;}};
  const buttons=[button];
  Object.assign(globalThis,{HTMLInputElement:Input,HTMLFormElement:Form,location:new URL(href),window:new EventTarget(),
    document:{querySelectorAll:selector=>selector==="input"?inputs:[]},getComputedStyle:()=>({visibility:"visible",display:"block",opacity:"1"})});window.top=window;
  delete globalThis.__vaultLoginSubmission;
  return {form,username,password,inputs,button,buttons};
}
function fill(options={}) {return pageFields("login",location.href,credential,{submissionToken:"public-token",...options});}
function submit() {return pageFields("submit-login",location.href,{submissionToken:"public-token"});}
test("username-only then readonly username/password steps fill first and submit separately once",async()=>{
  for(const stage of ["username","password"]){const p=page(stage);assert.deepEqual(fill(),{filled:true,loginStage:stage,canSubmit:true});
    assert.equal(p.form.submits,0);assert.deepEqual(await submit(),{submitted:true});assert.equal(p.form.submits,1);assert.equal(p.form.submittedWith,p.button);
    assert.ok(submit().error);assert.equal(p.form.submits,1);}
});
test("automatic password continuation refuses prefilled password or a different displayed account",()=>{
  let p=page();p.password.value="already typed";assert.ok(fill({automaticPassword:true}).error);assert.equal(p.password.stored,"already typed");
  p=page();p.username.value="different@example.com";assert.ok(fill({automaticPassword:true}).error);assert.equal(p.password.stored,"");
  p=page();assert.deepEqual(fill({automaticPassword:true}),{filled:true,loginStage:"password",canSubmit:true});
});
test("unsafe password method and destination refuse filling",()=>{
  for(const mutate of [
    p=>{p.form.action="https://example.com/login";p.form.method="get";},
    p=>{p.form.action="https://example.com/login";p.form.method="post";p.button.attrs.formaction="yes";p.button.formAction="https://attacker.invalid/collect";},
    p=>{p.form.action="https://example.com/login";p.form.method="post";p.button.attrs.formmethod="get";p.button.formMethod="get";},
  ]){const p=page();mutate(p);assert.ok(fill().error);assert.equal(p.password.stored,"");assert.equal(p.form.submits,0);}
});
test("ambiguous buttons remain fill-only",()=>{
  const p=page();p.buttons.push({...p.button});
  assert.equal(fill().canSubmit,false);assert.ok(submit().error);assert.equal(p.form.submits,0);
});
test("automatic continuation checks editable account fields too",()=>{
  const p=page();p.username.readOnly=false;p.username.value="other@example.com";
  assert.ok(fill({automaticPassword:true}).error);assert.equal(p.password.stored,"");
});
test("submit revalidates overrides and consumes its capability even on failure",async()=>{
  const p=page("password","https://example.com/login");p.form.method="post";assert.equal(fill().canSubmit,true);
  p.button.attrs.formaction="override";p.button.formAction="https://attacker.invalid";
  assert.ok((await submit()).error);delete p.button.attrs.formaction;assert.ok(submit().error);assert.equal(p.form.submits,0);
});
test("OTP uses a one-shot submission capability too",async()=>{
  const p=page("username");p.username.type="text";p.username.autocomplete="one-time-code";
  assert.deepEqual(pageFields("code",location.href,{mode:"code",code:"123456",expiresAt:Date.now()+30000},{submissionToken:"public-token"}),{filled:true,canSubmit:true});
  assert.deepEqual(await submit(),{submitted:true});assert.equal(p.form.submits,1);
  assert.ok(submit().error);assert.equal(p.form.submits,1);
});

test("a fresh password field after username input can be filled but cannot inherit automatic submission", () => {
  const p = page();
  p.username.readOnly = false;
  p.username.value = "";
  p.username.dispatchEvent = event => {
    if (event.type !== "input") return;
    p.password.isConnected = false;
    p.inputs[1] = new HTMLInputElement({...p.password, isConnected: true});
  };
  assert.equal(fill().canSubmit, false);
  assert.equal(p.inputs[1].value, credential.password);
  assert.ok(submit().error);
  assert.equal(p.form.submits, 0);
});

test("replacing the form around a connected password during fill cannot transfer submission", () => {
  const p = page();
  const replacement = new HTMLFormElement();
  p.password.dispatchEvent = () => { p.password.form = p.button.form = replacement; };
  assert.equal(fill().canSubmit, false);
  assert.ok(submit().error);
  assert.equal(replacement.submits, 0);
});

test("a deferred form replacement keeps its copied password guarded and invalidates pending submission", async () => {
  const p = page("password", "https://example.com/session");
  const listeners = [];
  globalThis.window = {addEventListener(name, fn, capture) { if (name === "submit" && capture) listeners.push(fn); }};
  window.top = window;
  assert.equal(fill().canSubmit, true);
  await Promise.resolve();
  const replacement = new HTMLFormElement();
  p.password.isConnected = false;
  p.inputs[1] = new HTMLInputElement({...p.password, form: replacement, isConnected: true});
  p.button.form = replacement;
  replacement.elements = [p.inputs[1], p.button];
  assert.ok((await submit()).error);
  assert.equal(p.form.submits + replacement.submits, 0);
  replacement.method = "get";
  const event = {target: replacement, preventDefault() { this.defaultPrevented = true; }};
  for (const listener of listeners) listener(event);
  assert.equal(event.defaultPrevented, true);
});

test("a new-window target can submit only while the recorded target is unchanged", async () => {
  for (const change of [false, true]) {
    const p = page("password", "https://example.com/session");
    p.form.target = "_blank";
    assert.equal(fill().canSubmit, true);
    if (change) p.form.target = "_self";
    const result = await submit();
    assert.ok(change ? result.error : result.submitted);
    assert.equal(p.form.submits, change ? 0 : 1);
  }
});

test("a submitter losing its form owner cannot turn into a standalone click", async () => {
  const p = page();
  let clicks = 0;
  p.button.click = () => clicks++;
  p.form.parentElement = {querySelectorAll: () => [p.button]};
  assert.equal(fill().canSubmit, true);
  p.button.form = null;
  assert.ok((await submit()).error);
  assert.equal(clicks + p.form.submits, 0);
});

test("React unmount after the password input event reports delivery without submitting again", () => {
  const p = page();
  p.password.dispatchEvent = event => {
    if (event.type === "input") { p.password.isConnected = false; p.inputs.pop(); }
  };
  const outcome = fill();
  assert.equal(p.password.value, credential.password);
  assert.equal(outcome.filled, true);
  assert.equal(outcome.loginStage, "password");
  assert.ok(submit().error);
});

test("a pick that replaced partial text submits like any other explicit fill", async () => {
  for (const withPassword of [false, true]) {
    const p = page("username"); p.username.stored = "publ";
    if (withPassword) p.inputs.push(p.password);
    globalThis.__vaultInline = {loginAnchor: token => token === "picker-token" ? p.username : null};
    try {
      assert.ok(fill().error); assert.ok(fill({replaceUsernameToken: "old-token"}).error); assert.equal(p.username.stored, "publ");
      assert.deepEqual(fill({replaceUsernameToken: "picker-token"}), {filled: true, loginStage: withPassword ? "password" : "username", canSubmit: true});
      assert.equal(p.username.stored, credential.username); assert.deepEqual(await submit(), {submitted: true}); assert.equal(p.form.submits, 1);
    } finally { delete globalThis.__vaultInline; }
  }
});

test("a login fill replaces the typed step 1 even when it writes nothing; other fills do not",()=>{
  let forgotten=0;globalThis.__vaultInline={forgetStep1(){forgotten++;}};
  try {
    let p=page("username");p.username.value=credential.username;
    assert.equal(fill().filled,true);assert.deepEqual(p.username.events,[],"the text was already there");assert.equal(forgotten,1);
    p=page("username");p.username.value="other@example.com";assert.ok(fill().error);assert.equal(forgotten,1);
    p=page("username");p.username.type="text";p.username.autocomplete="one-time-code";
    pageFields("code",location.href,{mode:"code",code:"123456",expiresAt:Date.now()+30000},{submissionToken:"public-token"});assert.equal(forgotten,1);
  } finally {delete globalThis.__vaultInline;}
});
