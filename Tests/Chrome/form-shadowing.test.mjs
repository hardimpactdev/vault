import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {pageFields} from "../../ChromeExtension/fields.js";
import {passwordFields} from "../../SafariExtension/password-fields.js";

// A form's named controls shadow its properties, as [LegacyOverrideBuiltIns] does in
// browsers: <input name="action"> makes form.action that input. The prototype getters
// below compute the real values from attributes, as HTMLFormElement's do.
// Public synthetic values only.
class EventTarget {
  addEventListener() {}
  removeEventListener() {}
}
class Node extends EventTarget {
  get isConnected() { return this._connected ?? true; }
  get ownerDocument() { return this._ownerDocument ?? globalThis.document; }
  get parentElement() { return this._parentElement ?? null; }
  getRootNode() { return this._ownerDocument ?? globalThis.document; }
  contains(el) { return this.controls?.includes(el) ?? false; }
}
class Element extends Node {
  getAttribute(name) { return this.attrs[name] ?? null; }
  hasAttribute(name) { return name in this.attrs; }
  querySelectorAll() { return this.buttons ?? []; }
}
class Form extends Element {
  constructor(attrs, controls = [], buttons = []) {
    super();
    Object.assign(this, {attrs, controls, buttons, submits: 0, valid: true});
    for (const el of [...controls, ...buttons]) el.form = this;
    // Shadowing: every named control becomes an own property of the form.
    for (const el of controls) if (el.name) Object.defineProperty(this, el.name, {value: el, configurable: true});
  }
  get action() { const value = this.attrs.action; return value ? new URL(value, location.href).href : location.href; }
  get method() { const value = String(this.attrs.method ?? "").toLowerCase(); return value === "post" || value === "dialog" ? value : "get"; }
  get target() { return this.attrs.target ?? ""; }
  get elements() { return this.controls; }
  checkValidity() { return this.valid; }
  requestSubmit(button) { this.submits++; this.submittedWith = button; }
}
class Input extends Element {
  constructor(values) {
    super();
    Object.assign(this, {attrs: {}, type: "text", name: "", id: "", autocomplete: "", maxLength: -1,
      disabled: false, readOnly: false, stored: "", events: []}, values);
  }
  getClientRects() { return this.type === "hidden" ? [] : [{}]; }
  getBoundingClientRect() { return {left: 0, top: 0, bottom: 40, right: 200, width: 200, height: 40}; }
  dispatchEvent(event) { this.events.push(event.type); }
  set value(value) { this.stored = value; }
  get value() { return this.stored; }
}

const credential = {mode: "login", username: "public@example.com", password: "public-password"};
let submitListeners;
function page(formAttrs, shadowing, href = "https://example.com/login", buttonAttrs = {}) {
  const username = new Input({type: "email", autocomplete: "username"});
  const password = new Input({type: "password", autocomplete: "current-password"});
  const named = shadowing.map(name => new Input({type: "hidden", name, stored: "public"}));
  const button = new Input({type: "submit", textContent: "Sign in", attrs: buttonAttrs,
    formAction: buttonAttrs.formaction ? new URL(buttonAttrs.formaction, href).href : undefined,
    formMethod: buttonAttrs.formmethod,
    getClientRects: () => [{}]});
  const form = new Form(formAttrs, [username, password, ...named], [button]);
  username._parentElement = form; password._parentElement = form;
  for (const el of named) el._parentElement = form;
  const inputs = [username, password, ...named];
  submitListeners = [];
  const win = {};
  win.top = win;
  const doc = {nodeType: 9, defaultView: win, querySelectorAll: selector => selector === "input" ? inputs : []};
  Object.assign(win, {EventTarget, Node, Element, HTMLFormElement: Form, HTMLInputElement: Input, Event,
    getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1"}),
    addEventListener: (type, handler) => { if (type === "submit") submitListeners.push(handler); },
    removeEventListener() {}});
  Object.assign(globalThis, {EventTarget, Node, Element, HTMLFormElement: Form, HTMLInputElement: Input, location: new URL(href), window: win,
    document: doc,
    getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1"}),
    addEventListener: (type, handler) => { if (type === "submit") submitListeners.push(handler); }});
  delete globalThis.__vaultLoginSubmission;
  return {form, username, password, button};
}
const shadows = [
  ["action"],
  ["method"],
  ["elements"],
  ["action", "method", "elements", "target", "getAttribute", "querySelectorAll", "contains", "parentElement", "ownerDocument", "addEventListener", "removeEventListener"],
];

test("named controls cannot make a cross-origin or HTTP action look same-origin", () => {
  for (const action of ["https://attacker.invalid/collect", "http://example.com/collect"]) {
    for (const names of shadows) {
      const p = page({action, method: "post"}, names);
      assert.ok(pageFields("login", location.href, credential).error, `${action} ${names}`);
      assert.equal(p.password.stored, "", `${action} ${names}`);
      assert.equal(p.username.stored, "", `${action} ${names}`);
    }
  }
});

test("shadowed explicit GET is still refused before filling", () => {
  for (const names of shadows) {
    const p = page({action: "/session", method: "get"}, names);
    assert.ok(pageFields("login", location.href, credential).error, String(names));
    assert.equal(p.password.stored, "", String(names));
  }
});

test("GET guard still stops a shadowed form that submits as GET", () => {
  for (const names of shadows) {
    const p = page({action: "/session"}, names);
    assert.deepEqual(pageFields("login", location.href, credential), {filled: true}, String(names));
    assert.equal(p.password.stored, credential.password);
    assert.equal(submitListeners.length, 2, String(names));
    let prevented = false;
    submitListeners[0]({target: p.form, submitter: p.button, defaultPrevented: false, preventDefault() { prevented = true; }});
    assert.ok(prevented, String(names));
    assert.equal(p.password.stored, credential.password, String(names));
  }
});

test("GET guard leaves a shadowed POST form alone", () => {
  const p = page({action: "/session", method: "post"}, ["action", "method", "elements"]);
  assert.deepEqual(pageFields("login", location.href, credential), {filled: true});
  let prevented = false;
  submitListeners[0]({target: p.form, submitter: p.button, defaultPrevented: false, preventDefault() { prevented = true; }});
  assert.equal(prevented, false);
  assert.equal(p.password.stored, credential.password);
});

test("auto-submit plan reads the real action, method and target of a shadowed form", async () => {
  const p = page({action: "/session", method: "post"}, ["action", "method", "elements", "target", "querySelectorAll", "contains", "parentElement", "ownerDocument", "addEventListener", "removeEventListener"]);
  assert.deepEqual(pageFields("login", location.href, credential, {submissionToken: "public-token"}),
    {filled: true, loginStage: "password", canSubmit: true});
  const plan = globalThis.__vaultLoginSubmission;
  assert.equal(plan.action, "https://example.com/session");
  assert.equal(plan.method, "post");
  assert.equal(plan.target, "");
  assert.deepEqual(await pageFields("submit-login", location.href, {submissionToken: "public-token"}), {submitted: true});
  assert.equal(p.form.submits, 1);
});

test("submitter formaction and formmethod overrides are still checked on shadowed forms", () => {
  for (const buttonAttrs of [
    {formaction: "https://attacker.invalid/collect"},
    {formaction: "http://example.com/collect"},
    {formmethod: "get"},
  ]) {
    const p = page({action: "/session", method: "post"}, ["action", "method", "elements", "querySelectorAll"], "https://example.com/login", buttonAttrs);
    assert.ok(pageFields("login", location.href, credential).error, JSON.stringify(buttonAttrs));
    assert.equal(p.password.stored, "", JSON.stringify(buttonAttrs));
  }
});

test("Chrome password capture reads the real action and method of a shadowed form", async () => {
  const source = await fs.readFile(new URL("../../ChromeExtension/form-policy.js", import.meta.url), "utf8") + "\n" +
    await fs.readFile(new URL("../../ChromeExtension/browser-content.js", import.meta.url), "utf8");
  for (const [action, method, names, saved] of [
    ["/login", "post", ["action", "method", "elements", "querySelectorAll"], true],
    ["https://attacker.invalid/login", "post", ["action"], false],
    ["http://example.com/login", "post", ["action", "method"], false],
    ["/login", "get", ["method", "elements"], false],
  ]) {
    const sent = [], listeners = {};
    const scope = {window: {}, location: {protocol: "https:", origin: "https://example.com", href: "https://example.com/login"}, URL, Date, performance,
      innerHeight: 800, innerWidth: 1000, HTMLFormElement: Form, HTMLInputElement: Input, Element,
      chrome: {runtime: {onMessage: {addListener() {}, removeListener() {}}, getManifest: () => ({version: "test"}), sendMessage: async m => { sent.push(m); return {}; }}},
      getComputedStyle: () => ({display: "block", visibility: "visible", opacity: "1"}),
      addEventListener(n, f) { listeners[n] = f; }, removeEventListener() {},
      document: {visibilityState: "visible", addEventListener(n, f) { listeners[n] = f; }, removeEventListener() {}}};
    scope.window.top = scope.window;
    globalThis.location = new URL(scope.location.href);
    vm.runInNewContext(source, scope);
    const user = new Input({type: "email", stored: "public@example.com"}), pass = new Input({type: "password", stored: "public-password"});
    const form = new Form({action, method}, [user, pass, ...names.map(name => new Input({type: "hidden", name}))]);
    const origQuery = Element.prototype.querySelectorAll;
    Element.prototype.querySelectorAll = function () { return this.controls; };
    listeners.pointerdown({isTrusted: true, type: "pointerdown"});
    listeners.submit({target: form, isTrusted: true});
    Element.prototype.querySelectorAll = origQuery;
    assert.equal(sent.length, saved ? 1 : 0, `${action} ${method} ${names}`);
    if (saved) assert.equal(sent[0].password, "public-password");
  }
});

test("Safari capture reads the real action, method and elements of a shadowed form", () => {
  for (const [action, method, names, saved] of [
    ["/account", "post", ["action", "method", "elements", "getAttribute", "isConnected"], true],
    ["https://attacker.invalid/account", "post", ["action", "method"], false],
    ["http://example.com/account", "post", ["action", "method"], false],
    ["/account", "get", ["method", "elements"], false],
  ]) {
    const user = new Input({type: "email", stored: "public@example.com"});
    const pass = new Input({type: "password", autocomplete: "current-password", stored: "public-password"});
    const form = new Form({action, method}, [user, pass, ...names.map(name => new Input({type: "hidden", name}))]);
    Object.assign(globalThis, {EventTarget, Node, Element, HTMLFormElement: Form, HTMLInputElement: Input, location: new URL("https://example.com/account"), window: {},
      document: {visibilityState: "visible", activeElement: pass}, getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1"})});
    window.top = window;
    delete globalThis.__vaultPasswordForm;
    const result = passwordFields("capture-password", location.href);
    if (saved) assert.deepEqual(result, {username: "public@example.com", password: "public-password"}, `${action} ${names}`);
    else assert.ok(result.error, `${action} ${method} ${names}`);
  }
});
