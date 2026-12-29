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
  const buttons=[button],others=[];
  Object.assign(globalThis,{HTMLInputElement:Input,HTMLFormElement:Form,location:new URL(href),window:new EventTarget(),
    document:{querySelectorAll:selector=>selector==="input"?inputs:selector==="*"?[form,...inputs,...others]:[]},getComputedStyle:el=>({visibility:"visible",display:el?.style?.display??"block",opacity:"1"})});window.top=window;
  delete globalThis.__vaultLoginSubmission;
  return {form,username,password,inputs,button,buttons,others,Input};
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

// Step 2 of a multi-step login (security-review/71). `text` is an element's own text; `line`
// is what a person reads on its line, when inline siblings belong to it.
const automatic = {automaticPassword: true}, user = credential.username;
function chip(text, {attrs = {}, line, display = "block", shown = true, parentElement = null} = {}) {
  return {childNodes: [{nodeType: 3, data: text}], innerText: line ?? text, parentElement, isConnected: true, style: {display},
    getAttribute: name => attrs[name] ?? null, getClientRects: () => shown ? [{}] : [],
    closest: selector => selector === "a[href]" && attrs.href ? {getAttribute: name => attrs[name]} : null};
}
const chips = (...values) => p => p.others.push(...values);
const hidden = (values = {}) => p => p.inputs.push(new p.Input({form: p.form, type: "hidden", stored: user, ...values}));
const ariaHidden = (values = {}) => p => {
  const el = new p.Input({form: p.form, type: "email", name: "identifier", stored: user, ...values});
  el.getAttribute = name => name === "aria-hidden" ? "true" : null; p.inputs.push(el);
};
const visibleUser = (values = {}) => p => p.inputs.unshift(new p.Input({form: p.form, type: "email", autocomplete: "username", stored: user, ...values}));
// A password step without any account field, plus the given signs.
function stepTwo(...signs) { const p = page(); p.inputs.shift(); for (const sign of signs) sign(p); return p; }
function check(accepted, name, ...signs) {
  const p = stepTwo(...signs), outcome = fill(automatic);
  if (accepted) { assert.deepEqual(outcome, {filled: true, loginStage: "password", canSubmit: true}, name); assert.equal(p.password.stored, credential.password, name); }
  else { assert.ok(outcome.error, name); assert.equal(p.password.stored, "", name); assert.deepEqual(p.password.events, [], name); assert.equal(p.form.submits, 0, name); }
  return p;
}
test("a password step confirms the account with any one kind of sign", async () => {
  const cases = {
    "readonly input": [visibleUser({readOnly: true})], "disabled input": [visibleUser({disabled: true})], "editable input": [visibleUser()],
    "hidden identifier": [hidden({name: "identifier"})], "hidden email": [hidden({id: "hiddenEmail"})], "hidden nested name": [hidden({name: "user[email]"})],
    "hidden autocomplete": [hidden({autocomplete: "section-login username"})], "aria-hidden input": [ariaHidden()], "other letter case": [hidden({name: "username", stored: " PUBLIC@Example.com "})],
    "data-email": [chips(chip("P", {attrs: {"data-email": user}}))], "data-identifier": [chips(chip("", {attrs: {"data-identifier": user}}))],
    "chip text": [chips(chip(` ${user}\n`))], "text in a sentence": [chips(chip(`Signed in as ${user}.`))], "aria-hidden chip text": [chips(chip(user, {attrs: {"aria-hidden": "true"}}))],
    "text in brackets": [chips(chip(`Public Person (${user})`))], "all of them": [visibleUser({readOnly: true}), hidden({name: "identifier"}), chips(chip(user, {attrs: {"data-email": user}}))],
  };
  for (const [name, signs] of Object.entries(cases)) {
    const p = check(true, name, ...signs);
    assert.deepEqual(await submit(), {submitted: true}, name); assert.equal(p.form.submits, 1, name);
  }
});
test("one sign of another account refuses, also beside a matching one", () => {
  const other = "other@example.com";
  const conflicts = {
    "readonly input": visibleUser({readOnly: true, stored: other}), "editable input": visibleUser({stored: other}), "empty input": visibleUser({stored: ""}),
    "hidden input": hidden({name: "identifier", stored: other}), "aria-hidden input": ariaHidden({stored: other}), "hidden username": hidden({name: "username", stored: "other"}),
    "data-email": chips(chip("", {attrs: {"data-email": other}})), "data-identifier": chips(chip("", {attrs: {"data-identifier": other}})),
    "chip text": chips(chip(other)), "aria-hidden chip text": chips(chip(other, {attrs: {"aria-hidden": "true"}})), "second address": chips(chip(`${user} or ${other}`)),
    "masked address": chips(chip("p\u2022\u2022\u2022@example.com")),
  };
  const matches = {none: null, chip: chips(chip(user, {attrs: {"data-email": user}})), "hidden input": hidden({name: "identifier"}), "readonly input": visibleUser({readOnly: true})};
  for (const [name, conflict] of Object.entries(conflicts)) for (const [beside, match] of Object.entries(matches)) {
    check(false, `${name} beside ${beside}`, ...[match, conflict].filter(Boolean));
    check(false, `${beside} beside ${name}`, ...[conflict, match].filter(Boolean));
  }
});
test("text that only contains the username is another account", () => {
  const spoofs = ["evil-user@example.com", "user@example.com.evil.com", "xuser@example.com", "user@example.company", "evil/user@example.com", "o'user@example.com", "\u2022\u2022user@example.com"];
  for (const spoof of spoofs) for (const beside of [[], [hidden({name: "identifier", stored: "user@example.com"})]]) {
    const p = stepTwo(...beside, chips(chip(spoof)));
    assert.ok(pageFields("login", location.href, {...credential, username: "user@example.com"}, {submissionToken: "public-token", ...automatic}).error, spoof);
    assert.equal(p.password.stored, "", spoof);
  }
  // Inline siblings join into one address on screen.
  const line = chip("evil-", {line: `evil-${user}`}); check(false, "split address", chips(chip(user, {display: "inline", parentElement: line})));
});
test("no sign of the account refuses", () => {
  check(false, "nothing"); check(false, "a heading", chips(chip("Enter your password")));
  check(false, "text that is not displayed", chips(chip(user, {shown: false})));
  check(false, "an attribute that is not displayed", chips(chip("", {shown: false, attrs: {"data-email": user}})));
  check(false, "a contact link", chips(chip(user, {attrs: {href: `mailto:${user}`}})));
  check(false, "an unrelated hidden field", hidden({name: "login_challenge"})); check(false, "an empty hidden field", hidden({name: "username", stored: ""}));
  const p = stepTwo(hidden({name: "username"}));
  for (const username of [undefined, null, "", " "]) assert.ok(pageFields("login", location.href, {...credential, username}, automatic).error);
  assert.equal(p.password.stored, "");
});
test("other fields and a contact link say nothing about the account", () => {
  const match = hidden({name: "identifier"});
  for (const [name, sign] of Object.entries({token: hidden({name: "login_challenge", stored: "abc"}), remember: hidden({name: "remember_user", stored: "1"}),
    honeypot: hidden({name: "email", stored: ""}), client: hidden({name: "client_identifier", stored: "web"}), contact: chips(chip("help@example.com", {attrs: {href: "mailto:help@example.com"}}))}))
    check(true, name, match, sign);
});
test("a username that can be an ordinary word counts only as an element's whole text", () => {
  const fillAs = (username, ...signs) => { const p = stepTwo(...signs); return [pageFields("login", location.href, {...credential, username}, automatic), p]; };
  for (const [text, line] of [["admin", "admin"], ["admin", "Welcome admin."], ["Admin", "Hi, Admin!"]]) assert.equal(fillAs("admin", chips(chip(text, {line})))[0].filled, true, line);
  for (const [text, line] of [["The admin panel", "The admin panel"], ["admin", "evil-admin"], ["admin", "admin.other"], ["admin", "admin@example.com"], ["administrator", "administrator"]]) {
    const [outcome, p] = fillAs("admin", chips(chip(text, {line}))); assert.ok(outcome.error, line); assert.equal(p.password.stored, "");
  }
});
test("a confirmed account does not lift the form rules", () => {
  for (const mutate of [p => { p.form.action = "https://attacker.invalid/collect"; }, p => { p.form.action = location.href; p.form.method = "get"; },
    p => { p.form.action = location.href; p.button.attrs.formaction = "yes"; p.button.formAction = "https://attacker.invalid/"; }])
    check(false, String(mutate), hidden({name: "identifier"}), mutate);
  // Vault cannot guard this form's submission.
  check(false, "submit guard", hidden({name: "identifier"}), () => { globalThis.window = {}; window.top = window; });
});
test("an explicit pick needs no confirmation", () => {
  const p = stepTwo(chips(chip("other@example.com"))); assert.equal(fill().filled, true); assert.equal(p.password.stored, credential.password);
});
test("a fill that fails after the page had the password says so", () => {
  let p = stepTwo(hidden({name: "identifier"})); p.password.dispatchEvent = () => { p.password.stored = ""; };
  let outcome = fill(automatic); assert.ok(outcome.error); assert.equal(outcome.delivered, true); assert.ok(submit().error);
  p = stepTwo(chips(chip("other@example.com"))); outcome = fill(automatic); assert.ok(outcome.error); assert.equal("delivered" in outcome, false);
});
