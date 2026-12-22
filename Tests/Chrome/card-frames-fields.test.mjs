import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {pageFields} from "../../ChromeExtension/fields.js";

// Field side of card fill in payment provider frames (security-review/64).
// Public synthetic values only; the real-Chrome proof uses real DOMs.
const card = {mode: "card", cardholderName: "Public Fixture", number: "4111111111111111", expMonth: "09", expYear: "2028", securityCode: "123", brand: "Visa"};
class Input {
  constructor(values) {
    Object.assign(this, {tagName: "INPUT", type: "text", name: "", id: "", autocomplete: "", maxLength: -1, placeholder: "",
      disabled: false, readOnly: false, isConnected: true, events: [], parentElement: null, form: null}, values);
  }
  getClientRects() { return [{}]; }
  getBoundingClientRect() { return {left: 10, top: 10, right: 310, bottom: 50, width: 300, height: 40}; }
  dispatchEvent(event) { this.events.push(event.type); }
  closest() { return null; }
  set value(value) { this.stored = value; }
  get value() { return this.stored ?? ""; }
}
function page({inputs: specs, frames = [], top = true, href = "https://pay.example/field", formAround = true}) {
  const form = {action: href, method: "post", getAttribute: name => name === "method" ? "post" : null,
    querySelectorAll: () => [], contains: el => inputs.includes(el) || frameElements.includes(el)};
  const inputs = specs.map(s => new Input({form: formAround ? form : null, ...s}));
  // A provider frame without a form: the fields share one container, as in a real DOM.
  const container = {parentElement: null, contains: el => inputs.includes(el), querySelectorAll: () => inputs};
  if (!formAround) for (const el of inputs) el.parentElement = container;
  const frameElements = frames.map(id => ({tagName: "IFRAME", frameId: id, name: `frame-${id}`, src: `https://pay.example/field?${id}`, closest: selector => formAround && selector === "form" ? form : null,
    parentElement: null, getClientRects: () => [{}]}));
  globalThis.HTMLInputElement = Input;
  globalThis.document = {activeElement: inputs[0],
    querySelectorAll: selector => selector === "select" ? [] : selector === "iframe,frame" ? frameElements : selector === "*" ? [] : inputs};
  globalThis.location = new URL(href);
  globalThis.window = new EventTarget(); window.top = top ? window : {};
  globalThis.getComputedStyle = () => ({visibility: "visible", display: "block", opacity: "1"});
  // inline.js shares this isolated world and names the frame element under the open picker.
  globalThis.__vaultInline = {frameAnchor: token => token === "public-token" ? frameElements[0] ?? null : null};
  return {inputs, form};
}

test("a provider frame with only expiry and security code fills them, in the format each field shows", () => {
  const {inputs} = page({top: false, inputs: [{autocomplete: "cc-exp", placeholder: "MM / YY"}, {autocomplete: "cc-csc", placeholder: "CVC"}]});
  assert.deepEqual(pageFields("inspect-card-frame", location.href), {mode: "card", roles: ["cc-exp", "cc-csc"]});
  assert.deepEqual(pageFields("card-frame", location.href, card), {filled: true, roles: ["cc-exp", "cc-csc"]});
  assert.deepEqual(inputs.map(el => el.stored), ["09 / 28", "123"]);
  // Braintree style: "MM/YY" with maxlength 5; four-digit years where the field asks for them.
  const second = page({top: false, inputs: [{autocomplete: "cc-exp", placeholder: "MM/YY", maxLength: 5}]});
  pageFields("card-frame", location.href, card); assert.equal(second.inputs[0].stored, "09/28");
  const third = page({top: false, inputs: [{autocomplete: "cc-exp", placeholder: "MM / YYYY"}]});
  pageFields("card-frame", location.href, card); assert.equal(third.inputs[0].stored, "09 / 2028");
});

test("a combined provider frame (number, MM/YY, CVC) fills all three; frame modes refuse the top frame", () => {
  const {inputs} = page({top: false, formAround: false, inputs: [{autocomplete: "cc-number", placeholder: "1234 1234 1234 1234"},
    {autocomplete: "cc-exp", placeholder: "MM / YY"}, {autocomplete: "cc-csc", placeholder: "CVC"}]});
  assert.deepEqual(pageFields("card-frame", location.href, card), {filled: true, roles: ["cc-number", "cc-exp", "cc-csc"]});
  assert.deepEqual(inputs.map(el => el.stored), ["4111111111111111", "09 / 28", "123"]);
  const topPage = page({top: true, inputs: [{autocomplete: "cc-number"}]});
  assert.ok(pageFields("card-frame", location.href, card).error);
  assert.equal(topPage.inputs[0].stored, undefined);
  // The top part only runs in the top frame.
  page({top: false, frames: [3], inputs: [{autocomplete: "cc-name"}]});
  assert.ok(pageFields("card-top", location.href, card, {token: "public-token"}).error);
});

test("the top page fills the card fields of the form around the provider frame, and nothing else", () => {
  const {inputs} = page({href: "https://shop.example/checkout", frames: [3], inputs: [{autocomplete: "cc-name"}, {autocomplete: "email", type: "email"}]});
  assert.deepEqual(pageFields("inspect-card-top", location.href, null, {token: "public-token"}), {mode: "card", roles: ["cc-name"], frames: [{name: "frame-3", src: "https://pay.example/field?3"}]});
  assert.deepEqual(pageFields("card-top", location.href, card, {token: "public-token"}), {filled: true, roles: ["cc-name"]});
  assert.deepEqual(inputs.map(el => el.stored), ["Public Fixture", undefined]);
  // Another picker token: nothing.
  const other = page({href: "https://shop.example/checkout", frames: [3], inputs: [{autocomplete: "cc-name"}]});
  assert.ok(pageFields("card-top", location.href, card, {token: "another-token"}).error);
  assert.equal(other.inputs[0].stored, undefined);
  // A section with a card number of its own is another card form: the top fills nothing.
  const own = page({href: "https://shop.example/checkout", frames: [3], inputs: [{autocomplete: "cc-name"}, {autocomplete: "cc-number"}]});
  assert.deepEqual(pageFields("inspect-card-top", location.href, null, {token: "public-token"}), {mode: "card", roles: [], frames: [{name: "frame-3", src: "https://pay.example/field?3"}]});
  assert.deepEqual(pageFields("card-top", location.href, card, {token: "public-token"}), {filled: true, roles: []});
  assert.ok(own.inputs.every(el => el.stored === undefined));
});

test("frame fills keep the card rules: GET or cross-origin forms refused, typed text kept", () => {
  let state = page({top: false, inputs: [{autocomplete: "cc-number"}]});
  state.form.action = "https://attacker.invalid/collect";
  assert.ok(pageFields("card-frame", location.href, card).error);
  state = page({top: false, inputs: [{autocomplete: "cc-number"}]});
  state.form.getAttribute = name => name === "method" ? "get" : null;
  assert.ok(pageFields("card-frame", location.href, card).error);
  state = page({top: false, inputs: [{autocomplete: "cc-number", stored: "5555"}]});
  assert.ok(pageFields("card-frame", location.href, card).error);
  assert.equal(state.inputs[0].stored, "5555");
});

// frame.js: what a provider frame reports, and when.
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const frameSource = await fs.readFile(new URL("../../ChromeExtension/frame.js", import.meta.url), "utf8");
function frameScript({top = false} = {}) {
  const sent = [], listeners = new Map();
  const input = new Input({autocomplete: "cc-number", getBoundingClientRect: () => ({left: 2, top: 3, right: 302, bottom: 43, width: 300, height: 40})});
  const other = new Input({autocomplete: "email", type: "email"});
  const scope = {location: {protocol: "https:"}, window: {}, setTimeout, clearTimeout, URL,
    getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1", borderLeftWidth: "0", boxShadow: "none", backgroundColor: "transparent"}),
    document: {activeElement: null, visibilityState: "visible", hasFocus: () => true, querySelectorAll: () => [],
      addEventListener(name, fn) { listeners.set(name, fn); }, removeEventListener() {}},
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getFrameId: () => 4,
      sendMessage(message) { sent.push(message); return Promise.resolve(); }, onMessage: {addListener() {}, removeListener() {}}}}};
  scope.window.top = top ? scope.window : {};
  scope.window.parent = {};
  vm.createContext(scope);
  vm.runInContext(detectorSource + "\n" + frameSource, scope);
  const fire = (name, values) => listeners.get(name)?.({isTrusted: true, composedPath: () => [values.target ?? input], ...values});
  return {sent, input, other, scope, fire, focus: el => { scope.document.activeElement = el; fire("focusin", {target: el}); }};
}

test("a provider frame reports only role and box, and only after the user's own press", async () => {
  const f = frameScript();
  f.fire("pointerdown", {isTrusted: false}); f.fire("pointerdown", {target: f.other});
  assert.equal(f.sent.length, 0);
  f.fire("pointerdown", {}); f.focus(f.input);
  // The press is reported once focus has settled in the field.
  await new Promise(resolve => setTimeout(resolve, 90));
  assert.equal(f.sent.length, 1, "press then focus reports once");
  assert.deepEqual(Object.keys(f.sent[0]).sort(), ["action", "box", "contentVersion", "kind", "role"]);
  assert.deepEqual(JSON.parse(JSON.stringify({...f.sent[0], contentVersion: undefined})), {action: "frame-card", kind: "press", role: "cc-number",
    box: {left: 2, top: 3, width: 300, height: 40}});
  assert.ok(!JSON.stringify(f.sent).includes("4111"));
  // The top frame never runs it.
  assert.equal(frameScript({top: true}).scope.__vaultCardFrame, undefined);
});

test("Tab inside the frame counts unless cancelled; a bare focus is sent as 'focus' for the worker to pair", async () => {
  let f = frameScript();
  const key = {key: "Tab", defaultPrevented: false};
  f.fire("keydown", key); f.focus(f.input);
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.deepEqual(f.sent.map(m => m.kind), ["tab"]);
  f = frameScript();
  f.fire("keydown", {key: "Tab", defaultPrevented: true}); f.focus(f.input);
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.deepEqual(f.sent.map(m => m.kind), []);
  f = frameScript();
  f.focus(f.input);
  assert.deepEqual(f.sent.map(m => m.kind), ["focus"]);
});

test("a form whose named control shadows form.hidden still counts as visible (Stripe's card form)", () => {
  const {inputs, form} = page({top: false, inputs: [{autocomplete: "cc-number"}]});
  // form.hidden is the <input name="hidden"> element; the attribute is absent.
  Object.assign(form, {hidden: {tagName: "INPUT"}, parentElement: null, attributes: []});
  inputs[0].parentElement = form;
  const original = globalThis.Element;
  globalThis.Element = class { hasAttribute(name) { return (this.attributes ?? []).includes(name); } };
  try {
    assert.deepEqual(pageFields("inspect-card-frame", location.href), {mode: "card", roles: ["cc-number"]});
    form.attributes = ["hidden"];
    assert.ok(pageFields("inspect-card-frame", location.href).roles?.length !== 1);
  } finally { globalThis.Element = original; }
});
