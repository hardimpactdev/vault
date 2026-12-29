import test from "node:test";
import assert from "node:assert/strict";
import {pageFields} from "../../ChromeExtension/fields.js";
import {box, textPage} from "./text-layout-fixture.mjs";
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
    document:textPage(others,selector=>selector==="input"?inputs:selector==="*"?[form,...inputs]:[]),getComputedStyle:el=>({visibility:"visible",display:"block",opacity:"1",overflow:"visible",...el?.style})});window.top=window;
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

// Step 2 of a multi-step login (security-review/71).
const automatic = {automaticPassword: true}, user = credential.username;
const chip = (text, options) => box("div", options, text), inlineBlock = (...children) => box("span", {style: {display: "inline-block"}}, ...children);
const inline = (...children) => box("b", {style: {display: "inline"}}, ...children), flex = (gap, ...children) => box("div", {style: {display: "flex"}, gap}, ...children);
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
});
test("an address is read as it stands on screen, however its elements are styled", () => {
  const identity = hidden({name: "identifier"}), longer = {
    "inline prefix": box("div", {}, "evil-", inline(user)), "inline-block prefix": box("div", {}, "evil-", inlineBlock(user)), "inline-block suffix": box("div", {}, inlineBlock(user), ".evil.com"),
    "suffix in its own box": box("div", {}, inlineBlock(user), inlineBlock(".evil.com")), "nested boxes": box("div", {}, inlineBlock("evil", inlineBlock("-", inline(user)))),
    "flex items": flex(0, box("span", {}, "evil-"), box("span", {}, user)), "flex items with a trimmed space": flex(0, box("span", {}, "evil- "), box("span", {}, ` ${user}`)),
    "a narrow gap": flex(3, box("span", {}, "evil-"), box("span", {}, user)), "a split name": box("div", {}, "evil-", inlineBlock("public@"), inlineBlock("example.com")),
  };
  for (const [name, el] of Object.entries(longer)) { check(false, name, chips(el)); check(false, `${name} beside a matching input`, identity, chips(el)); }
  const discrete = {
    "inline-block": box("div", {}, inlineBlock(user)), "after a space": box("div", {}, "Signed in as ", inlineBlock(user)), "with an avatar": flex(12, box("span", {}, "P"), box("span", {}, user)),
    "an inline-block avatar": box("div", {}, box("span", {style: {display: "inline-block"}, margin: 12}, "P"), inlineBlock(user)), "before a line break": box("div", {}, user, box("br"), "Not you?"),
    "before a block": box("div", {}, user, chip("Not you?")), "split over boxes": box("div", {}, inlineBlock("public@"), inlineBlock("example.com")),
    "after screen reader text": box("div", {}, box("span", {clipped: true, style: {overflow: "hidden"}}, "Account"), inlineBlock(user)),
  };
  for (const [name, el] of Object.entries(discrete)) { check(true, name, chips(el)); check(true, `${name} beside a matching input`, identity, chips(el)); }
});
test("no sign of the account refuses", () => {
  check(false, "nothing"); check(false, "a heading", chips(chip("Enter your password")));
  check(false, "text that is not displayed", chips(chip(user, {shown: false})));
  check(false, "an attribute that is not displayed", chips(chip("x", {shown: false, attrs: {"data-email": user}})));
  check(false, "a contact link", chips(box("div", {}, "Contact ", box("a", {style: {display: "inline"}, attrs: {href: `mailto:${user}`}}, user))));
  check(false, "an unrelated hidden field", hidden({name: "login_challenge"})); check(false, "an empty hidden field", hidden({name: "username", stored: ""}));
  const p = stepTwo(hidden({name: "username"}));
  for (const username of [undefined, null, "", " "]) assert.ok(pageFields("login", location.href, {...credential, username}, automatic).error);
  assert.equal(p.password.stored, "");
});
test("other fields and a contact link say nothing about the account", () => {
  const match = hidden({name: "identifier"});
  for (const [name, sign] of Object.entries({token: hidden({name: "login_challenge", stored: "abc"}), remember: hidden({name: "remember_user", stored: "1"}),
    honeypot: hidden({name: "email", stored: ""}), client: hidden({name: "client_identifier", stored: "web"}), contact: chips(box("div", {}, "Help: ", box("a", {style: {display: "inline"}, attrs: {href: "mailto:help@example.com"}}, "help@example.com")))}))
    check(true, name, match, sign);
});
test("a username that is no address counts where the page names an account", async () => {
  const run = (...signs) => { const p = stepTwo(...signs); return [pageFields("login", location.href, {...credential, username: "admin"}, {submissionToken: "public-token", ...automatic}), p]; };
  const identity = hidden({name: "username", stored: "admin"});
  const named = ["Signed in as admin", "Signed in as admin.", "You are signed in as Admin", "You're currently logged in as admin. Not you?", "Welcome back. Signed in as: admin", "Signed in as admin Not you?", "Signed in as admin on example.com",
    "Signed in as Ada Lovelace (admin)", "Username: admin", "Account:admin", "Ingelogd als admin", "Angemeldet als admin", "admin", "Welcome admin.", "Hi, Admin!", "A admin"];
  for (const text of named) {
    const [outcome, p] = run(chips(chip(text))); assert.equal(outcome.filled, true, text); assert.equal(p.password.stored, credential.password, text);
    assert.deepEqual(await submit(), {submitted: true}, text); assert.equal(p.form.submits, 1, text);
  }
  for (const el of [box("div", {}, "Signed in as ", inline("admin")), box("div", {}, "Signed in as ", inlineBlock("admin"), " ", inline("Not you?")), flex(6, box("span", {}, "Signed in as"), box("span", {}, "admin")), flex(3, box("span", {}, "Signed in as"), box("span", {}, "admin"))])
    assert.equal(run(chips(el))[0].filled, true);
  const others = ["Signed in as guest", "You are logged in as guest.", "Signed in as administrator", "Signed in as evil-admin", "Signed in as admin.other", "Signed in as admin2", "Signed in as guest. Not admin?", "Signed in as Ada Lovelace", "Username: guest", "Ingelogd als guest", "Welcome back. Signed in as guest"];
  for (const text of others) for (const beside of [[], [identity], [chips(chip("admin"))]]) {
    const [outcome, p] = run(...beside, chips(chip(text))); assert.ok(outcome.error, text); assert.equal(p.password.stored, "", text); assert.deepEqual(p.password.events, []); assert.ok(submit().error); assert.equal(p.form.submits, 0, text);
  }
  for (const el of [box("div", {}, "Signed in as ", inlineBlock("evil-"), inlineBlock("admin")), box("div", {}, "Signed in as ", inline("guest")), flex(3, box("span", {}, "Signed in as"), box("span", {}, "guest"))]) assert.ok(run(identity, chips(el))[0].error);
  // Prose says nothing: it neither confirms the account nor contradicts one.
  const prose = ["The admin panel", "Ask an admin for help", "administrator", "evil-admin", "admin.other", "You must be signed in as admin to change this", "Signed in as an administrator, you can change this.", "If you are signed in as guest, sign out first", "Welcome back", "Welcome, Ada", "Sign in as guest", "Username:"];
  for (const text of prose) { assert.ok(run(chips(chip(text)))[0].error, text); assert.equal(run(identity, chips(chip(text)))[0].filled, true, text); }
});
// A visible field that has a place in the page's text, as well as in the form.
const placed = (values = {}) => {
  const p = globalThis, el = new p.HTMLInputElement({type: "text", autocomplete: "username", stored: "admin", readOnly: true, ...values});
  return Object.assign(el, {nodeType: 1, tagName: "INPUT", childNodes: [], style: {display: "inline-block"}});
};
const link = text => box("a", {style: {display: "inline"}, attrs: {href: "/change"}}, text), label = (...children) => box("label", {style: {display: "inline"}}, ...children);
// Runs an automatic fill for "admin". `make` returns the text elements, once the page exists.
function forAdmin(make, {beside = false} = {}) {
  const p = stepTwo(...(beside ? [hidden({name: "username", stored: "admin"})] : [])), shown = make(p); p.others.push(...[shown].flat());
  const outcome = pageFields("login", location.href, {...credential, username: "admin"}, {submissionToken: "public-token", ...automatic});
  return {p, outcome};
}
async function fillsOnce(name, make, options) {
  const {p, outcome} = forAdmin(make, options); assert.deepEqual(outcome, {filled: true, loginStage: "password", canSubmit: true}, name); assert.equal(p.password.stored, credential.password, name);
  assert.deepEqual(await submit(), {submitted: true}, name); assert.ok(submit().error, name); assert.equal(p.form.submits, 1, name);
}
function refusesAll(name, make, options) {
  const {p, outcome} = forAdmin(make, options); assert.ok(outcome.error, name); assert.equal(p.password.stored, "", name); assert.deepEqual(p.password.events, [], name);
  assert.ok(submit().error, name); assert.equal(p.form.submits, 0, name);
}
test("a stated account is read in every ordinary layout", async () => {
  const layouts = {
    heading: name => chip(`Signed in as ${name}`), "name below": name => box("div", {}, chip("Signed in as"), chip(name)), "line break": name => box("div", {}, "Signed in as", box("br"), name),
    "beside a logo": name => flex(12, box("span", {}, "Example"), box("span", {}, `Signed in as ${name}`)), "at the far side": name => flex(80, box("span", {}, "Signed in as"), box("span", {}, name)),
    "in brackets": name => chip(`(Signed in as ${name})`), "after a symbol": name => chip(`\u2713 Signed in as ${name}`), "with a link": name => box("div", {}, "Signed in as ", inline(name), " ", link("Modify")),
    "name in a link": name => box("div", {}, "Signed in as ", link(name)), "label and value": name => box("div", {}, chip("Username:"), chip(name)),
    "password prompt": name => chip(`Enter your password for ${name}`), "prompt for an account": name => chip(`Please enter the password for account ${name}.`), "marked prompt": name => box("h2", {}, "Enter your password for ", inline(name)),
    "marked prompt with an end": name => box("h2", {}, "Enter your password for ", inline(name), " to continue"), "name below the prompt": name => box("div", {}, chip("Enter your password for"), chip(name)),
  };
  for (const [name, layout] of Object.entries(layouts)) {
    if (name !== "marked prompt with an end") await fillsOnce(name, () => layout("admin"));
    await fillsOnce(`${name} beside a matching input`, () => layout("admin"), {beside: true});
    for (const other of ["guest", "administrator", "evil-admin", "admin2", "admin.other"]) { refusesAll(`${name}: ${other}`, () => layout(other)); refusesAll(`${name}: ${other} beside a matching input`, () => layout(other), {beside: true}); }
  }
});
test("a marked name confirms the account only in a sentence about signing in", async () => {
  const yes = [[inline("admin"), "'s password"], ["Hi ", inline("admin"), ", enter your password"], ["Continue as ", inline("admin")], ["Password for the ", inline("admin"), " account"]];
  for (const parts of yes) await fillsOnce(JSON.stringify(parts.length), () => box("p", {}, ...parts));
  const no = [["The ", inline("admin"), " panel"], ["You must be signed in as ", inline("admin"), " to change this"], ["Ask ", inline("admin"), " for a new password"], ["Only ", inline("admin"), " can sign in"],
    ["Sign in to the ", inline("admin"), " panel"], ["Enter your password for the ", inline("admin"), " panel"], ["Log in to ", inline("admin"), " tools"], ["Your account: open ", inline("admin"), " settings"],
    ["Enter the password of ", inline("administrator")], ["Password: evil-", inline("admin")], ["Password: ", inline("admin"), ".other"], ["Password: ", inline("admin"), "istrator"]];
  for (const parts of no) refusesAll(JSON.stringify(parts.map(part => part.innerText ?? part)), () => box("p", {}, ...parts));
  // Neither the prompt for a website nor other prose contradicts a matching field.
  for (const text of ["Enter your password for this website", "Enter your password for security reasons", "Enter your password for Example", "Enter your password for your account", "Enter your password", "Account: Sign out", "Stay signed in as long as you like"])
    await fillsOnce(text, () => chip(text), {beside: true});
});
test("the value of a labelled field is the name, and an action beside it is not", async () => {
  const row = (value, action, extra = {}) => p => { const el = placed({form: p.form, stored: value, ...extra}); p.inputs.unshift(el); return box("div", {}, label("Username: ", el), " ", ...action); };
  for (const [name, action] of Object.entries({Edit: [link("Edit")], Modify: [link("Modify")], "any words": [link("Not the right one?")], button: [box("button", {style: {display: "inline-block"}}, "Edit")], text: ["Edit"], none: []})) {
    await fillsOnce(name, row("admin", action)); await fillsOnce(`${name}, editable`, row("ADMIN", action, {readOnly: false}));
    refusesAll(`${name}, other`, row("guest", action)); refusesAll(`${name}, other beside a matching input`, row("guest", action), {beside: true});
  }
  // An action without a field, a field below its label, and an empty field that is no username.
  await fillsOnce("action only", () => box("div", {}, "Username: ", link("Edit")), {beside: true});
  await fillsOnce("below", p => { const el = placed({form: p.form}); p.inputs.unshift(el); return box("div", {}, chip("Username:"), el, " ", link("Edit")); });
  await fillsOnce("empty", p => box("div", {}, "Account: ", placed({form: p.form, stored: "", autocomplete: "off", name: "q"}), " ", link("Search")), {beside: true});
  // A field that only the words before it name as the account.
  refusesAll("unnamed field", p => box("div", {}, "Signed in as ", placed({form: p.form, stored: "guest", autocomplete: "off"})), {beside: true});
  refusesAll("separate statement", p => [row("admin", [link("Edit")])(p), chip("Signed in as guest")]);
});
const block = (tag, ...children) => box(tag, {}, ...children), span = text => box("span", {style: {display: "inline"}}, text);
test("a marked name is read with everything around it", async () => {
  // The reported prompt, as the only sign.
  await fillsOnce("prompt", () => block("h2", "Enter your password for ", box("strong", {style: {display: "inline"}}, "admin")));
  for (const parts of [["Enter ", inline("admin"), "'s password"], [inline("admin"), "\u2019s account"], ["Hi ", inline("admin"), ", enter your password"], ["Proceed as ", inline("admin")], ["Enter your password for my ", inline("admin"), " account to continue"],
    ["Password for ", inline("admin"), " to continue"], ["Enter the password for the ", inline("admin"), " account"]]) await fillsOnce(JSON.stringify(parts.length), () => block("p", ...parts));
  // Elements that touch the name make it another one, alone and beside a matching input.
  const joined = {suffix: [inline("admin"), span("2")], prefix: [span("evil-"), inline("admin")], both: [span("x"), inline("admin"), span("y")], domain: [inline("admin"), span("."), span("other")]};
  for (const [name, parts] of Object.entries(joined)) for (const words of ["Enter your password for ", "Signed in as ", "Username: "]) {
    refusesAll(`${words}${name}`, () => block("h2", words, ...parts)); refusesAll(`${words}${name} beside a matching input`, () => block("h2", words, ...parts), {beside: true});
  }
  for (const [name, parts] of Object.entries(joined)) for (const [before, after] of [["", "'s account"], ["Continue as ", ""], ["Hi ", ", enter your password"], ["Password for the ", " account"]])
    refusesAll(`${before}${name}${after}`, () => block("p", before, ...parts, after));
  // A prompt that names another account.
  for (const parts of [["Enter your password for the ", inline("guest"), " account"], ["Enter ", inline("guest"), "'s password"], ["Enter your password for the guest account"], ["Enter guest's password"]])
    refusesAll(parts.length, () => block("p", ...parts), {beside: true});
  for (const text of ["Enter your password for the same account", "Enter the user's password", "Enter your password for your Example account"]) await fillsOnce(text, () => chip(text), {beside: true});
});
test("a role name is an account where the page states one", async () => {
  const as = (username, text, stored) => {
    const p = stepTwo(...(stored ? [hidden({name: "username", stored})] : []), chips(block("h2", text)));
    return [pageFields("login", location.href, {...credential, username}, {submissionToken: "public-token", ...automatic}), p];
  };
  for (const role of ["security", "help", "access", "verification", "support", "password", "log", "required", "a.user", "a-admin", "the.boss", "someone.else"]) for (const words of ["Signed in as", "You are logged in as", "Username:", "Account:"]) {
    const text = `${words} ${role}`;
    for (const stored of [undefined, "admin"]) {
      const [outcome, p] = as("admin", text, stored); assert.ok(outcome.error, text); assert.equal(p.password.stored, "", text); assert.deepEqual(p.password.events, [], text); assert.ok(submit().error); assert.equal(p.form.submits, 0, text);
    }
    const [outcome, p] = as(role, text); assert.equal(outcome.filled, true, text); assert.equal(p.password.stored, credential.password);
    assert.deepEqual(await submit(), {submitted: true}, text); assert.equal(p.form.submits, 1, text);
  }
  // No account: a role that is described, an action, and the purpose of a prompt.
  for (const text of ["Signed in as an administrator", "Signed in as someone", "Username: Edit", "Username: Change", "Account: Log out", "Enter your password for security", "Enter your password for verification purposes"])
    assert.equal(as("admin", text, "admin")[0].filled, true, text);
  assert.equal(as("security", "Enter your password for security")[0].filled, true);
  // Only "Signed in as" can add the username in brackets.
  for (const text of ["Username: guest (admin)", "Enter your password for guest (admin)"]) assert.ok(as("admin", text, "admin")[0].error, text);
});
test("a linked display name keeps the username in brackets behind it", async () => {
  const profile = text => box("a", {style: {display: "inline"}, attrs: {href: "/profile"}}, text), button = text => box("button", {style: {display: "inline-block"}}, text);
  const headers = {
    "linked name": name => block("p", "Signed in as ", profile("Operations Team"), ` (${name})`), "linked name and an action": name => block("p", "Signed in as ", profile("Operations Team"), ` (${name}) `, link("Switch")),
    "marked username": name => block("p", "Signed in as ", profile("Operations Team"), " (", inline(name), ")"), "linked username": name => block("p", "Signed in as ", profile("Operations Team"), " (", profile(name), ")"),
    "styled brackets": name => block("p", "Signed in as ", profile("Operations Team"), " ", inlineBlock(`(${name})`)), "name in a button": name => block("p", "Signed in as ", button("Operations Team"), ` (${name})`),
    "name below": name => block("div", chip("Signed in as"), block("p", profile("Operations Team"), ` (${name})`)), "plain text": name => chip(`Signed in as Operations Team (${name})`),
  };
  for (const [name, header] of Object.entries(headers)) {
    await fillsOnce(name, () => header("admin")); await fillsOnce(`${name} beside a matching input`, () => header("admin"), {beside: true});
    for (const other of ["guest", "administrator", "evil-admin"]) { refusesAll(`${name}: ${other}`, () => header(other)); refusesAll(`${name}: ${other} beside a matching input`, () => header(other), {beside: true}); }
    // A label states the username itself, on another line or behind the header.
    refusesAll(`${name} and a label`, () => [header("admin"), chip("Username: guest")], {beside: true});
  }
  for (const [name, parts] of Object.entries({"plain label": [" Username: guest"], "label behind a link": [" ", link("Switch"), " Username: guest"], "label in a box": [" ", inlineBlock("Username: guest")]}))
    refusesAll(name, () => block("p", "Signed in as ", profile("Operations Team"), " (admin)", ...parts), {beside: true});
  refusesAll("label behind the linked name", () => block("p", "Signed in as ", profile("Operations Team"), " Username: guest"), {beside: true});
  await fillsOnce("matching label", () => block("p", "Signed in as ", profile("Operations Team"), " (admin) Username: admin"));
  await fillsOnce("prose around a link", () => block("p", "Go to your ", link("account"), ": change the settings there"), {beside: true});
  // Brackets that follow something else do not belong to the name.
  for (const action of [link("Switch"), button("Switch"), link("Need help?")]) refusesAll("brackets behind an action", () => block("p", "Signed in as ", profile("guest"), " ", action, " (admin)"), {beside: true});
  refusesAll("a linked label", () => block("p", "Username: ", profile("guest"), " (admin)"), {beside: true});
});
test("a label keeps its field when a hint stands between them", async () => {
  for (const [value, works] of [["admin", true], ["guest", false]]) for (const below of [false, true]) {
    const make = p => { const el = placed({form: p.form, stored: value}); p.inputs.unshift(el); return below ? block("div", chip("Username: (required)"), block("div", el)) : block("div", label("Username: ", span("required"), " ", el), " ", link("Edit")); };
    if (works) await fillsOnce("hint", make); else refusesAll("hint", make, {beside: true});
  }
  await fillsOnce("labels in a column", () => block("div", chip("Username:"), chip("Password:")), {beside: true});
});
test("an address excuses a person's name only in the same account card", () => {
  const separate = {
    "label in a header": [block("header", "Username: guest"), block("main", chip(user))], "statement in a header": [block("header", "Signed in as guest"), block("main", chip(user))],
    "nested header": [block("header", chip("Signed in as guest")), block("main", chip(user))], "another box": [chip("Signed in as guest"), block("div", chip(user))],
    "landmark role": [box("div", {attrs: {role: "banner"}}, "Signed in as guest"), block("div", user)], "the form": [chip("Signed in as guest"), block("form", user)],
    "label in the same card": [block("div", chip("Username: guest"), chip(user))], "label above the value": [block("div", chip("Account:"), chip("guest"), chip(user))], "user label": [block("section", chip("User: guest"), chip(user))],
    "prompt in the same card": [block("div", chip("Enter your password for guest"), chip(user))], "name in a header": [block("header", chip("Signed in as"), chip("guest")), block("main", chip(user))],
  };
  for (const [name, elements] of Object.entries(separate)) { check(false, name, chips(...elements)); check(false, `${name} beside a matching input`, hidden({name: "identifier"}), chips(...elements)); }
  const cards = {
    "one box": block("div", chip("Signed in as Ada Lovelace"), chip(user)), "in a header": block("header", chip("Signed in as Ada Lovelace"), chip(user)), "three lines": block("section", chip("Signed in as"), chip("Ada Lovelace"), chip(user)),
    "line break": block("p", "Signed in as Ada Lovelace", box("br"), user), "marked name": block("div", block("p", "Signed in as ", inline("Ada Lovelace")), block("p", user)),
  };
  for (const [name, el] of Object.entries(cards)) check(true, name, chips(el));
  // The card does not lift a conflict elsewhere.
  check(false, "card and a label", chips(cards["one box"], chip("Username: guest")));
});
test("an account card may show a person's name above the address", () => {
  const card = (name, address) => box("div", {}, chip("Signed in as"), chip(name), chip(address));
  check(true, "card", chips(card("Ada Lovelace", user))); check(true, "one line", chips(chip("Signed in as Ada Lovelace"), chip(user)));
  check(false, "another address", chips(card("Ada Lovelace", "other@example.com"))); check(false, "no address", hidden({name: "identifier"}), chips(card("guest", "Not you?")));
});
test("an email account is contradicted by another stated name", () => {
  check(false, "guest", hidden({name: "identifier"}), chips(chip("Signed in as guest"))); check(true, "greeting", hidden({name: "identifier"}), chips(chip("Welcome, Ada")));
});
test("an editable username keeps the text the page shows; only the password is filled", async () => {
  for (const stored of ["PUBLIC@example.com", " public@Example.com ", user]) {
    const p = stepTwo(visibleUser({stored})); assert.deepEqual(fill(automatic), {filled: true, loginStage: "password", canSubmit: true}, stored);
    assert.equal(p.inputs[0].stored, stored); assert.deepEqual(p.inputs[0].events, []); assert.equal(p.password.stored, credential.password);
    assert.deepEqual(await submit(), {submitted: true}); assert.equal(p.form.submits, 1); assert.equal(p.inputs[0].stored, stored); assert.ok(submit().error);
  }
  check(false, "another account", visibleUser({stored: "OTHER@example.com"}));
  // A fill the user asked for still never replaces other text without a pick for that field.
  const p = stepTwo(visibleUser({stored: "PUBLIC@example.com"})); assert.ok(fill().error); assert.equal(p.password.stored, "");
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
