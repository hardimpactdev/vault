import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {otpOverlayFixture} from "./otp-overlay-fixture.mjs";
const source = await fs.readFile(new URL("../../ChromeExtension/inline.js", import.meta.url), "utf8");
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const pause = () => new Promise(resolve => setTimeout(resolve, 16));

// Models the measured iOS WebKit behavior: with the keyboard open, fixed CSS
// top:195px produced client top:-60px (visualViewport.offsetTop was 255px).
function fixture({webkit = true, offsetX = 0, offsetY = 255, card = false, username = false, height = 397, top = 384, open, safari = false, values = {}, fieldHeight = 40, wrapper} = {}) {
  const f = otpOverlayFixture(), requests = [], events = new Map(), windowEvents = new Map();
  let receive, mutation, covered = false, parentOpacity = "1";
  const viewport = {offsetLeft: offsetX, offsetTop: offsetY, width: 393, height,
    addEventListener(name, fn) { events.set(name, fn); }, removeEventListener() {}};
  const shift = () => ({x: webkit ? -viewport.offsetLeft : 0, y: webkit ? -viewport.offsetTop : 0});
  const rect = (left, top, width, height) => ({left, top, x: left, y: top, width, height, right: left + width, bottom: top + height});
  const input = f.overlay;
  input.focus = () => {f.scope.document.activeElement = input;};
  Object.assign(input, card ? {tagName: "INPUT", type: "text", autocomplete: "cc-number", name: "cardnumber", style: {display: "block", visibility: "visible", opacity: "1"}}
    : username ? {type: "email", autocomplete: "username", name: "email", style: {display: "block", visibility: "visible", opacity: "1"}}
    : {type: "password", autocomplete: "current-password", name: "password", style: {display: "block", visibility: "visible", opacity: "1"}});
  input.getBoundingClientRect = () => rect(24 + shift().x, top + shift().y, 300, fieldHeight);
  Object.assign(input, values);
  // A painted ancestor of the input with its own vertical extent.
  if (wrapper) input.parentElement = {parentElement: input.parentElement, getBoundingClientRect: () => rect(24 + shift().x, wrapper.top + shift().y, 300, wrapper.height),
    style: {borderLeftWidth: "0", boxShadow: "none", backgroundColor: "rgb(240, 240, 240)"}};
  // Top-layer content the page shows after Vault's popover (popover, modal dialog).
  const topLayer = [];
  f.scope.document.querySelectorAll = selector => selector === ":popover-open" ? [f.hosts.at(-1), ...topLayer].filter(Boolean)
    : selector === "dialog[open]" ? topLayer.filter(el => el.tag === "dialog") : selector === "*" ? [input, ...topLayer] : [input];
  const create = f.scope.document.createElement;
  f.scope.document.createElement = tag => {
    const el = create(tag);
    if (tag === "iframe") el.contentWindow = {};
    el.getBoundingClientRect = () => rect(parseFloat(el.style.left) + shift().x, parseFloat(el.style.top) + shift().y,
      parseFloat(el.style.width), parseFloat(el.style.height));
    const style = el.style;
    Object.defineProperty(style, "cssText", {set(text) {
      for (const rule of text.split(";")) {
        const [key, value] = rule.split(":"); if (!value) continue;
        style[key.replace(/-([a-z])/g, (_, char) => char.toUpperCase())] = value.replace(/!important/g, "");
      }
    }});
    if (tag === "div") {
      Object.assign(style, {filter: "none", transform: "none", clipPath: "none"});
      el.parentElement = f.scope.document.documentElement;
    }
    return el;
  };
  f.scope.document.elementFromPoint = (x, y) => {
    const host = f.hosts.at(-1), box = host?.getBoundingClientRect();
    if (covered || !host?.isConnected || x < box.left || x > box.right || y < box.top || y > box.bottom) return input;
    return host;
  };
  const scope = {...f.scope, ...(safari ? {__vaultSafariDocument: "public-document"} : {}), URL, innerWidth: 393, innerHeight: 793, visualViewport: viewport,
    getComputedStyle: el => el === f.scope.document.documentElement ? {opacity: parentOpacity, visibility: "visible", filter: "none"} : el.style,
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getURL: p => `chrome-extension://test/${p}`,
      async sendMessage(message) { requests.push(message);
        if (message.action === "open-inline" && open) await open;
        return message.action === "open-inline" ? {token: "public-token"} : {}; },
      onMessage: {addListener(fn) {receive = fn;}, removeListener() {}}}},
    MutationObserver: class {constructor(fn) {mutation = fn;} observe() {} disconnect() {}},
    addEventListener(name, fn) {windowEvents.set(name, fn);}, removeEventListener() {}, setTimeout, clearTimeout, setInterval, clearInterval};
  vm.createContext(scope); vm.runInContext(detectorSource + "\n" + source, scope);
  return {...f, scope, requests, input, message: value => receive(value, {}, () => {}),
    resize: value => receive({action: "resize-inline", token: "public-token", height: value}, {}, () => {}),
    type(value, isTrusted = true) { input.value = value; f.listeners.get("input")({isTrusted, composedPath: () => [input]}); },
    typed: () => requests.filter(r => ["invalidate-inline", "filter-inline"].includes(r.action)).map(({action, token, query}) => query === undefined ? [action, token] : [action, token, query]), viewport, events, windowEvents, topLayer, rect, mutate: () => mutation(),
    cover: () => {covered = true;}, hideAncestor: () => {parentOpacity = "0";},
    verify: () => {let result; receive({action: "verify-inline", token: "public-token"}, {}, value => result = value.visible); return result;}};
}

test("only the current extension frame can resize or recover; automatic recovery is bounded", async () => {
  const f=fixture();await pause();
  const message=(action,extra={})=>f.windowEvents.get("message")({isTrusted:true,
    origin:"chrome-extension://test",source:f.frames.at(-1).contentWindow,data:{action,height:100},...extra});
  const host=f.hosts.at(-1), original=f.frames.at(-1).contentWindow;
  // Rows never size the picker through page messages (they would reveal row count and lock state).
  message("vault-picker-size");assert.equal(host.style.height,"60px");
  message("vault-picker-disconnected",{source:{}});assert.equal(host.style.height,"60px");
  message("vault-picker-disconnected",{origin:"https://example.com"});assert.equal(host.style.height,"60px");
  message("vault-picker-disconnected",{isTrusted:false});assert.equal(host.style.height,"60px");
  message("vault-picker-disconnected");assert.equal(host.style.height,"100px");
  await new Promise(resolve=>setTimeout(resolve,550));assert.equal(f.frames.length,2);
  message("vault-picker-disconnected",{source:original});assert.equal(f.hosts.at(-1).style.height,"60px");
  message("vault-picker-disconnected");await pause();assert.equal(f.frames.length,2);
  f.scope.document.activeElement=f.hosts.at(-1);
  message("vault-picker-retry");await pause();assert.equal(f.frames.length,3);
  assert.equal(f.scope.document.activeElement,f.overlay);
  f.cover();message("vault-picker-retry");await pause();assert.equal(f.frames.length,3);
  f.scope.__vaultInline.dispose();
});

for (const webkit of [true, false]) {
  test(`picker remains visible with keyboard and panned viewport (${webkit ? "WebKit" : "layout client coordinates"})`, async () => {
    const f = fixture({webkit}); await pause();
    assert.equal(f.verify(), true);
    const host = f.hosts.at(-1);
    f.mutate(); assert.equal(host.removed, undefined);
    for (const offset of [260, 280, 255, 0]) {
      f.viewport.offsetTop = offset;
      f.events.get("scroll")();
      f.mutate(); assert.equal(f.verify(), true);
      assert.equal(host.removed, undefined);
    }
    assert.equal(f.requests.filter(r => r.action === "open-inline").length, 1);
    f.scope.__vaultInline.dispose();
  });
}
test("horizontal panning and viewport shrink keep the picker within the visible area", async () => {
  const f = fixture({offsetX: 30}); await pause();
  assert.equal(f.verify(), true);
  f.viewport.width = 270; f.viewport.height = 230;
  f.events.get("resize")(); assert.equal(f.verify(), true);
  const box = f.hosts.at(-1).getBoundingClientRect();
  assert.ok(box.left >= 0 && box.right <= 270 && box.top >= 0 && box.bottom <= 230);
  f.scope.__vaultInline.dispose();
});
for (const attack of ["popover", "modal-dialog", "fullscreen"]) {
  test(`a page ${attack} shown over the picker counts as covering it, even with pointer-events:none`, async () => {
    const f = fixture(); await pause(); assert.equal(f.verify(), true);
    const box = f.hosts.at(-1).getBoundingClientRect();
    // elementFromPoint skips pointer-events:none, so it still reports Vault's host.
    if (attack === "popover") f.topLayer.push({tag: "div", getBoundingClientRect: () => f.rect(0, 0, 393, 793)});
    if (attack === "modal-dialog") f.topLayer.push({tag: "dialog", matches: s => s === ":modal", getBoundingClientRect: () => f.rect(0, 0, 10, 10)});
    if (attack === "fullscreen") f.scope.document.fullscreenElement = {};
    assert.equal(f.verify(), false);
    f.scope.__vaultInline.dispose();
  });
}
test("a page popover elsewhere on the screen does not block the picker", async () => {
  const f = fixture(); await pause();
  const box = f.hosts.at(-1).getBoundingClientRect();
  f.topLayer.push({tag: "div", getBoundingClientRect: () => f.rect(0, box.bottom + 20, 100, 30)});
  assert.equal(f.verify(), true);
  f.scope.__vaultInline.dispose();
});
for (const attack of ["covered", "moved", "transparent", "ancestor", "hidden-tab", "outside-visual-viewport"]) {
  test(`keyboard coordinate correction still rejects ${attack} picker`, async () => {
    const f = fixture(); await pause(); assert.equal(f.verify(), true);
    const host = f.hosts.at(-1);
    if (attack === "covered") f.cover();
    if (attack === "moved") host.style.left = "180px";
    if (attack === "transparent") host.style.opacity = "0";
    if (attack === "ancestor") f.hideAncestor();
    if (attack === "hidden-tab") f.scope.document.visibilityState = "hidden";
    if (attack === "outside-visual-viewport") f.viewport.height = 80;
    assert.equal(f.verify(), false);
    f.mutate(); assert.equal(host.removed, true);
    f.scope.__vaultInline.dispose();
  });
}

test("card suggestions never open on a script focus, only after the user's own press or Tab", async () => {
  const f = fixture({card: true}); await pause();
  const opened = () => f.requests.filter(r => r.action === "open-inline").length;
  const on = name => f.listeners.get(name);
  const at = el => ({isTrusted: true, composedPath: () => [el]});
  // inspectFocused() and a trusted focusin from el.focus() do not open the card picker.
  assert.equal(opened(), 0);
  on("focusin")(at(f.overlay)); await pause(); assert.equal(opened(), 0);
  // A Tab the page cancelled (it then moved focus itself) does not count.
  const cancelled = {isTrusted: true, key: "Tab", defaultPrevented: false};
  on("keydown")(cancelled); on("focusin")(at(f.overlay)); cancelled.defaultPrevented = true;
  await pause(); assert.equal(opened(), 0);
  // An untrusted press does not count.
  on("pointerdown")({...at(f.overlay), isTrusted: false}); await pause(); assert.equal(opened(), 0);
  // A real Tab that lands on the field opens it.
  on("keydown")({isTrusted: true, key: "Tab", defaultPrevented: false}); on("focusin")(at(f.overlay));
  await pause(); assert.equal(opened(), 1); assert.equal(f.requests.at(-1).mode, "card");
  f.scope.__vaultInline.dispose();
});
test("a trusted press on the card field opens card suggestions", async () => {
  const f = fixture({card: true}); await pause();
  f.listeners.get("pointerdown")({isTrusted: true, composedPath: () => [f.overlay]}); await pause();
  assert.deepEqual(f.requests.filter(r => r.action === "open-inline").map(r => r.mode), ["card"]);
  f.scope.__vaultInline.dispose();
});

const settle = () => new Promise(resolve => setTimeout(resolve, 190));
const boxes = f => ({picker: f.hosts.at(-1).getBoundingClientRect(), field: f.input.getBoundingClientRect()});
const apart = ({picker, field}) => picker.top >= field.bottom || picker.bottom <= field.top;
test("the picker is as high as its rows and uses the visible space below the field", async () => {
  const f = fixture({webkit: false, offsetY: 0, height: 900, top: 100}); await pause();
  f.resize(552); let {picker} = boxes(f);
  assert.equal(picker.top, 146); assert.equal(picker.height, 552); assert.equal(f.verify(), true);
  f.resize(5000); ({picker} = boxes(f));
  assert.equal(picker.top, 146); assert.equal(picker.bottom, 892); assert.equal(f.verify(), true);
  for (const height of [NaN, Infinity, -Infinity, "80", null]) { f.resize(height); assert.equal(boxes(f).picker.height, 746); }
  f.resize(-20); assert.equal(boxes(f).picker.height, 40);
  f.scope.__vaultInline.dispose();
});
test("rows that need more room open above the field and never cover it", async () => {
  const f = fixture({webkit: false, offsetY: 0, height: 700, top: 500}); await pause();
  assert.equal(boxes(f).picker.top, 546);
  f.resize(400); let {picker} = boxes(f);
  assert.equal(picker.bottom, 494); assert.equal(picker.height, 400); assert.equal(f.verify(), true);
  f.resize(2000); ({picker} = boxes(f));
  assert.equal(picker.top, 8); assert.equal(picker.bottom, 494); assert.equal(f.verify(), true);
  // A list that shrinks while the user types stays on its side, against the field.
  f.resize(90); ({picker} = boxes(f)); assert.equal(picker.bottom, 494); assert.equal(picker.height, 90);
  f.scope.__vaultInline.dispose();
});
for (const webkit of [true, false]) test(`a keyboard-reduced viewport limits the picker beside the field (${webkit ? "WebKit" : "layout client coordinates"})`, async () => {
  const f = fixture({webkit}); await pause();
  for (const height of [397, 320, 230, 190]) {
    f.viewport.height = height; f.events.get("resize")(); f.resize(1200);
    const box = boxes(f), top = webkit ? 0 : 255;
    assert.ok(apart(box), `covers the field at ${height}`);
    assert.ok(box.picker.top >= top + 8 && box.picker.bottom <= top + height - 8, `inside the viewport at ${height}`);
    assert.equal(f.verify(), true);
  }
  // No usable space on either side: the picker cannot be clicked, and still covers nothing.
  f.viewport.height = 60; f.viewport.offsetTop = 374; f.events.get("resize")();
  assert.ok(apart(boxes(f))); assert.equal(f.verify(), false);
  f.scope.__vaultInline.dispose();
});
test("a page message never resizes the list, whatever it claims", async () => {
  const f = fixture({webkit: false, offsetY: 0, height: 900, top: 100}); await pause(); f.resize(500);
  const frame = f.frames.at(-1).contentWindow, origin = "chrome-extension://test";
  for (const event of [{source: frame, origin, data: {action: "resize-inline", token: "public-token", height: 80}},
    {source: {}, origin, data: {action: "vault-picker-disconnected", height: 80}},
    {source: frame, origin: "https://example.com", data: {action: "vault-picker-disconnected", height: 80}},
    {source: frame, origin, data: {action: "vault-picker-disconnected", height: NaN}}]) {
    f.windowEvents.get("message")({isTrusted: true, ...event});
    assert.equal(boxes(f).picker.height, 500);
  }
  f.scope.__vaultInline.dispose();
});

test("a username field opens with its text, then withdraws the list per key and filters after a pause", async () => {
  const f = fixture({username: true}); await pause();
  const first = f.requests.find(r => r.action === "open-inline");
  assert.equal(first.field, "username"); assert.equal(first.query, "");
  f.type("p"); assert.deepEqual(f.typed(), [["invalidate-inline", "public-token"]]);
  f.type("pu"); f.type("pub");
  assert.deepEqual(f.typed(), Array(3).fill(["invalidate-inline", "public-token"]), "nothing is filtered before the pause");
  await settle(); assert.deepEqual(f.typed().slice(3), [["filter-inline", "public-token", "pub"]]);
  f.type(""); await settle(); assert.deepEqual(f.typed().slice(4), [["invalidate-inline", "public-token"], ["filter-inline", "public-token", ""]]);
  assert.equal(f.frames.length, 1);
  // Text that is already there when the picker opens is its first query.
  f.listeners.get("keydown")({isTrusted: true, key: "Escape"}); f.input.value = "public@";
  f.listeners.get("focusin")({isTrusted: true, composedPath: () => [f.input]}); await pause();
  assert.equal(f.requests.filter(r => r.action === "open-inline").at(-1).query, "public@");
  f.scope.__vaultInline.dispose();
});
test("text typed while the picker opens is filtered once it is there", async () => {
  let release; const f = fixture({username: true, open: new Promise(resolve => { release = resolve; })}); await pause();
  f.type("pub"); assert.deepEqual(f.typed(), []);
  release(); await pause(); assert.deepEqual(f.typed(), [["invalidate-inline", "public-token"]]);
  await settle(); assert.deepEqual(f.typed().slice(1), [["filter-inline", "public-token", "pub"]]);
  f.scope.__vaultInline.dispose();
});
test("closing the picker drops the filter that is still waiting", async () => {
  const f = fixture({username: true}); await pause();
  f.type("pub"); f.listeners.get("keydown")({isTrusted: true, key: "Escape"}); f.type("publ"); await settle();
  assert.equal(f.typed().filter(([action]) => action === "filter-inline").length, 0);
  f.scope.__vaultInline.dispose();
});
test("script input, other fields and non-username fields never send text", async () => {
  const f = fixture({username: true}); await pause();
  f.type("scripted", false); await settle(); assert.deepEqual(f.typed(), []);
  f.listeners.get("input")({isTrusted: true, composedPath: () => [f.slots[0]]}); await settle(); assert.deepEqual(f.typed(), []);
  // The page turns the field into a password field: during the pause, then before a key.
  f.type("pub"); f.input.type = "password"; f.input.autocomplete = "current-password"; await settle();
  assert.deepEqual(f.typed(), [["invalidate-inline", "public-token"]]); assert.equal(f.hosts.at(-1).removed, true);
  f.scope.__vaultInline.dispose();
  const roles = {password: {type: "password", autocomplete: "current-password"}, "new-password": {type: "password", autocomplete: "new-password"},
    code: {type: "text", autocomplete: "one-time-code", name: "code", maxLength: 6}, card: {type: "text", autocomplete: "cc-number", name: "cardnumber", tagName: "INPUT"}};
  for (const [role, values] of Object.entries(roles)) for (const safari of [false, true]) {
    const g = fixture({username: true}); await pause();
    g.listeners.get("keydown")({isTrusted: true, key: "Escape"}); g.requests.length = 0;
    if (safari) g.scope.__vaultSafariDocument = "public-document";
    Object.assign(g.input, values); g.input.value = "public-secret";
    g.listeners.get("pointerdown")({isTrusted: true, composedPath: () => [g.input]}); await pause();
    g.type("public-secret-2"); await settle();
    assert.ok(!JSON.stringify(g.requests).includes("public-secret"), `${role} text stays in the page`);
    assert.deepEqual(g.typed(), [], role);
    if (role === "password") assert.equal(g.requests.find(r => r.action === "open-inline").field, "password");
    g.scope.__vaultInline.dispose();
  }
});
test("the login anchor is released only to the token of the open picker on that field", async () => {
  const f = fixture({username: true}); await pause();
  const anchor = value => f.scope.__vaultInline.loginAnchor(value);
  assert.equal(anchor("public-token"), f.input);
  for (const wrong of ["other", "", null, undefined]) assert.equal(anchor(wrong), null);
  f.input.isConnected = false; assert.equal(anchor("public-token"), null); f.input.isConnected = true;
  f.listeners.get("keydown")({isTrusted: true, key: "Escape"});
  for (const wrong of ["public-token", null, undefined]) assert.equal(anchor(wrong), null);
  f.scope.__vaultInline.dispose();
});

for (const [name, wrapper] of [["shorter", {top: 114, height: 20}], ["offset", {top: 90, height: 40}], ["taller", {top: 90, height: 68}]]) {
  test(`the picker stays clear of the input and of a ${name} painted wrapper, on both sides`, async () => {
    for (const side of ["below", "above"]) for (const safari of [false, true]) {
      const shift = side === "below" ? 0 : 400;
      const f = fixture({webkit: false, offsetY: 0, height: 700, top: 100 + shift, fieldHeight: 48, safari, wrapper: {...wrapper, top: wrapper.top + shift}}); await pause();
      for (const height of [side === "below" ? 300 : 400, 5000]) {
        f.resize(height); const box = boxes(f), painted = f.input.parentElement.getBoundingClientRect();
        const top = Math.min(box.field.top, painted.top), bottom = Math.max(box.field.bottom, painted.bottom);
        if (side === "below") assert.equal(box.picker.top, bottom + 6); else assert.equal(box.picker.bottom, top - 6);
        assert.ok(apart(box)); assert.equal(f.verify(), true);
        assert.equal(box.picker.height, Math.min(height, side === "below" ? 692 - bottom - 6 : top - 6 - 8));
      }
      f.scope.__vaultInline.dispose();
    }
  });
}

const phoneCode = {type: "text", name: "user[phone_code]", autocomplete: "one-time-code", inputMode: "numeric", maxLength: 6, labels: [{textContent: "Phone code"}]};
for (const safari of [false, true]) test(`a declared one-time code is never a username query, whatever its name says (${safari ? "Safari" : "Chrome"})`, async () => {
  const secret = "246810", quiet = f => assert.ok(!JSON.stringify(f.requests).includes(secret.slice(0, 3)), JSON.stringify(f.requests));
  const press = f => f.listeners.get("pointerdown")({isTrusted: true, composedPath: () => [f.input]});
  for (const values of [phoneCode, {...phoneCode, type: "email", name: "user_email", labels: [{textContent: "Email or username"}]},
    {...phoneCode, autocomplete: "", getAttribute: name => name === "autocomplete" ? "username one-time-code" : null}]) {
    // Already filled when the picker opens, then typed.
    const f = fixture({safari, values: {...values, value: secret}}); await pause(); press(f); await pause();
    const open = f.requests.filter(r => r.action === "open-inline");
    assert.equal(open.length, 1); assert.equal(open[0].mode, "code");
    assert.equal("query" in open[0], false); assert.equal("field" in open[0], false);
    f.type(secret + "1"); await settle(); assert.deepEqual(f.typed(), []); quiet(f);
    f.scope.__vaultInline.dispose();
    // A username field that becomes a code field during the pause.
    const g = fixture({username: true, safari}); await pause();
    g.type(secret); Object.assign(g.input, values); await settle();
    assert.deepEqual(g.typed(), [["invalidate-inline", "public-token"]]); quiet(g);
    assert.equal(g.scope.__vaultInline.loginAnchor("public-token"), null);
    g.scope.__vaultInline.dispose();
  }
});
test("a pick is obsolete after any later edit of its field, and once its picker is gone", async () => {
  const f = fixture({username: true}); await pause();
  const {editedSince} = f.scope.__vaultInline, first = f.requests.find(r => r.action === "open-inline").edit;
  assert.equal(editedSince("public-token", first), false); assert.equal(editedSince("other", first), true);
  f.type("scripted", false); assert.equal(editedSince("public-token", first), false);
  f.type("pub"); assert.equal(editedSince("public-token", first), true);
  const next = f.requests.at(-1); assert.equal(next.action, "invalidate-inline"); assert.equal(editedSince("public-token", next.edit), false);
  await settle(); assert.equal(f.requests.at(-1).action, "filter-inline"); assert.equal(f.requests.at(-1).edit, next.edit);
  f.listeners.get("keydown")({isTrusted: true, key: "Escape"}); assert.equal(editedSince("public-token", next.edit), true);
  f.scope.__vaultInline.dispose();
});

const helpers = (await Promise.all(["form-policy.js", "auto-submit.js"].map(file =>
  fs.readFile(new URL(`../../ChromeExtension/${file}`, import.meta.url), "utf8")))).join("\n");
// A username-first login page. `on` holds the page's own handlers, which run after Vault's
// capture listeners. The helpers dispatch what a browser does for a key or a press, including
// the click that Enter makes on the default button and the submit that an allowed click starts.
function step1Page({safari = false, button = {}, form: formValues = {}, extra = [], outside = false, shadow = false, sendsLater = false, quiet = false, frames = []} = {}) {
  const listeners = new Map(), windowEvents = new Map(), requests = [], timers = [];
  const style = {display: "block", visibility: "visible", opacity: "1"};
  const node = values => ({attrs: {}, isConnected: true, disabled: false, style, getClientRects() { return this.isConnected ? [{}] : []; },
    getBoundingClientRect: () => ({left: 0, top: 0, width: 200, height: 30, right: 200, bottom: 30}),
    getAttribute(name) { return this.attrs[name] ?? null; }, hasAttribute(name) { return name in this.attrs; },
    matches(selector) { return selector.split(",").includes(this.tag); }, parentElement: root, ...values});
  const field = values => node({tag: "input", tagName: "INPUT", name: "", id: "", autocomplete: "", maxLength: -1, value: "", valid: true, form,
    checkValidity() { return this.valid; }, willValidate: true, get validity() { return {valid: this.valid}; }, ...values});
  const root = {style, querySelectorAll: selector => find(selector), contains: () => true, parentElement: null};
  const bubbling = new Map(["form", "root", "window"].map(at => [at, new Set()]));
  const abortable = (events, at) => (name, fn, options) => {
    if (name === "submit" && options !== true) { bubbling.get(at).add(fn); options?.signal?.addEventListener("abort", () => bubbling.get(at).delete(fn)); return; }
    events.set(name, fn); options?.signal?.addEventListener("abort", () => { if (events.get(name) === fn) events.delete(name); }); };
  const form = {style, action: "https://example.com/session", method: "post", parentElement: root, ...formValues,
    getAttribute(name) { return this[name] ?? null; }, querySelectorAll: selector => find(selector).filter(el => el.form === form), contains: el => el.form === form, getRootNode: () => shadow ? shadowRoot : document, addEventListener: abortable(new Map(), "form"),
    get elements() { return [...inputs, ...buttons].filter(el => el.form === form); }};
  // A script's change of the method or target is recorded, whatever it sets it to after that.
  const observers = new Set(), attributes = {method: form.method, target: form.target};
  for (const attributeName of Object.keys(attributes)) Object.defineProperty(form, attributeName, {enumerable: true, get: () => attributes[attributeName], set(value) {
    for (const seen of observers) seen.records.push({attributeName, oldValue: attributes[attributeName] ?? null}); attributes[attributeName] = value; }});
  class Observer {
    records = [];
    observe(target, options) { if (target === form && options.attributeFilter?.join() === "method,target" && options.attributeOldValue) observers.add(this); }
    takeRecords() { return this.records.splice(0); }
    disconnect() { observers.delete(this); }
  }
  const input = field({type: "email", autocomplete: "username", name: "email"});
  const next = node({tag: "button", type: "submit", textContent: "Next", form: outside ? null : form, ...button});
  const inputs = [input, ...extra.map(field)], buttons = [next];
  // Same-origin frames, each with its own navigation. A blank one has no entry and reports nothing.
  const children = Object.fromEntries(frames.map(({name, blank = false}) => { const events = new Map();
    return [name, {name, events, document: {}, location: {href: "https://example.com/frame"}, navigation: {currentEntry: blank ? null : {}, addEventListener: abortable(events, "window")}}]; }));
  const find = selector => selector === "iframe,frame" ? Object.values(children).map(contentWindow => ({contentWindow})) : selector === "input" ? inputs.filter(el => el.isConnected) : selector === "*" ? [...inputs, ...buttons]
    : selector.startsWith("button,") ? buttons : [];
  // An open shadow root around the whole login. A submit event does not leave it, and after
  // dispatch the browser clears the event's target.
  const shadowListeners = new Map(), shadowRoot = {querySelectorAll: find, addEventListener: (name, fn, options) => abortable(shadowListeners, "root")(name, fn, options), removeEventListener: name => shadowListeners.delete(name)};
  const host = {tagName: "X-LOGIN", shadowRoot};
  const document = {visibilityState: "visible", activeElement: null, querySelectorAll: shadow ? selector => selector === "*" ? [host] : [] : find, addEventListener: (name, fn, options) => abortable(listeners, "root")(name, fn, options), removeEventListener: name => listeners.delete(name)};
  const location = {href: "https://example.com/login", protocol: "https:", origin: "https://example.com"};
  const window = {}; window.top = window;
  const on = {};
  const scope = {document, window, location, URL, TextEncoder, innerWidth: 1000, innerHeight: 800, getComputedStyle: el => el.style,
    ...(safari ? {__vaultSafariDocument: "public-document"} : {}),
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getURL: p => `chrome-extension://test/${p}`,
      async sendMessage(message) { requests.push(message); return {}; }, onMessage: {addListener() {}, removeListener() {}}}},
    MutationObserver: Observer, addEventListener: abortable(windowEvents, "window"), removeEventListener: name => windowEvents.delete(name),
    AbortController, navigation: {currentEntry: {}, addEventListener: abortable(windowEvents, "window")},
    setTimeout(fn, ms) { if (ms === 50) ms = 1; if (ms >= 10000) { timers.push(fn); return -timers.length; } return setTimeout(fn, ms); },
    clearTimeout(id) { if (id < 0) timers[-id - 1] = null; else clearTimeout(id); }, setInterval: () => 0, clearInterval() {}};
  vm.createContext(scope); vm.runInContext([detectorSource, helpers, source].join("\n"), scope);
  // At each step the page's listeners run first. A submit in a shadow root ends at that root.
  function bubble(event) {
    for (const at of shadow ? ["form", "root"] : ["form", "root", "window"]) {
      if (event.silent || (at !== "form" && event.stopped)) return;
      on[at + "Submit"]?.(event); [...bubbling.get(at)].forEach(fn => fn(event));
    }
  }
  const dispatch = (type, target, init = {}) => {
    const event = {type, target, isTrusted: true, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, composedPath: () => [target, document, window], ...init};
    event.eventPhase = 1; (shadow && type === "submit" ? shadowListeners : listeners).get(type)?.(event); on[type]?.(event); if (type === "submit") bubble(event); event.eventPhase = 0;
    if (shadow) event.target = null;
    return event;
  };
  // What the page starts: a new document, or a route of this one. The browser's own Reload and
  // a Back to another document leave the page without such an event.
  let announced = false;
  const navigate = (path, {sameDocument = false, type = "push", cancel = false, frame = null, ...init} = {}) => {
    const url = new URL(path, location.href).href;
    const event = {navigationType: type, destination: {url, sameDocument}, downloadRequest: null, formData: null, sourceElement: null, defaultPrevented: false, eventPhase: 2, ...init};
    (frame ? children[frame].events : windowEvents).get("navigate")?.(event); event.defaultPrevented = cancel; event.eventPhase = 0;
    if (sameDocument && !cancel && !frame) location.href = url;
    // The browser announces once that the page goes, right after this event.
    if (!sameDocument && !cancel && !frame) { windowEvents.get("beforeunload")?.(); announced = true; }
  };
  // What the browser makes of a form nothing cancelled: its method and address at this moment.
  function native(sender) {
    const own = sender?.attrs ?? {}, action = new URL(own.formaction ? sender.formAction : form.action, location.href);
    const method = String(own.formmethod ?? form.method ?? "").toLowerCase();
    if (method === "dialog" || form.isConnected === false) return;
    if (method !== "post") action.search = new URLSearchParams(form.elements.filter(el => el.tag === "input" && el.name && !el.disabled).map(el => [el.name, el.value]));
    navigate(action.href, {formData: method === "post" ? {} : null, sourceElement: sender ?? form, userInitiated: true});
  }
  const submit = (submitter = next, init) => {
    const event = dispatch("submit", form, {submitter, ...init});
    if (event.isTrusted && !event.defaultPrevented && !quiet) { if (sendsLater) setTimeout(native, 0, submitter); else native(submitter); }
    return event;
  };
  const click = (target = next, init) => {
    const event = dispatch("click", target, {detail: 1, ...init});
    // A disabled or removed button does nothing, and an invalid control stops the form.
    if (event.isTrusted && !event.defaultPrevented && target.type === "submit" && target.form && !target.disabled && target.isConnected &&
        (form.noValidate || form.elements.every(el => !el.willValidate || el.validity.valid))) submit(target);
    return event;
  };
  return {scope, children, input, next, form, inputs, buttons, field, node, location, on, requests, dispatch, navigate, submit, click,
    type(value, init) { input.value = value; dispatch("input", input, init); },
    enter(init = {}) { const event = dispatch("keydown", input, {key: "Enter", ...init});
      if (event.isTrusted && !event.defaultPrevented && !event.isComposing && next.form && next.type === "submit") click(next, {detail: 0}); },
    expire: () => timers.splice(0, timers.length, ...timers.map(() => null)).forEach(fn => fn?.()), leave: () => windowEvents.get("pagehide")(), unload: () => { if (!announced) windowEvents.get("beforeunload")?.(); announced = false; }, reload: () => windowEvents.get("beforeunload")?.(), listeners, windowEvents,
    inspect: () => windowEvents.get("popstate")(),
    passwordStep() { input.isConnected = false; const password = field({type: "password", autocomplete: "current-password"}); inputs.push(password); return password; },
    sent: () => requests.filter(r => r.action === "remember-step1-username").map(r => r.username)};
}
// Everything that could still prove a submission: the page redraws, navigates and goes away.
// The user does something else on the page.
const goOn = p => p.dispatch("keydown", p.next, {key: "a"});
// The page asks for the password, which is when step 1 matters.
const ask = p => { p.inputs.push(p.field({type: "password", autocomplete: "current-password"})); p.inspect(); };
const settled = async p => { await pause(); p.inspect(); p.navigate("/password"); await pause(); p.leave(); await pause(); return p.sent(); };
for (const safari of [false, true]) test(`a typed and submitted step-1 username is recorded once (${safari ? "Safari" : "Chrome"})`, async () => {
  for (const act of ["enter", "click", "submit"]) {
    const p = step1Page({safari}); p.type("a"); p.type(" ann@example.com ");
    await pause(); assert.deepEqual(p.sent(), [], "typing alone sends nothing");
    p.on.submit = () => assert.deepEqual(p.sent(), [], "the page's handlers decide first"); p[act]();
    await pause(); assert.deepEqual(p.sent(), ["ann@example.com"], act);
    assert.deepEqual(await settled(p), ["ann@example.com"], "once");
    const message = p.requests.find(r => r.action === "remember-step1-username");
    assert.equal(message.documentID, safari ? "public-document" : undefined);
    p.scope.__vaultInline.dispose();
  }
});
test("a submission that the page handles itself is recorded when the page moves on, before step 2 asks for anything", async () => {
  // A new route, or a username that is gone, is not enough: the page can still send the form.
  const quiet = {route: p => p.navigate("/password", {sameDocument: true}), "hash route": p => p.navigate("#/password", {sameDocument: true}),
    removed: p => { p.input.isConnected = false; }, hidden: p => { p.input.style = {...p.input.style, display: "none"}; }};
  const moves = {...Object.fromEntries(Object.entries(quiet).map(([name, move]) => [name, async p => { move(p); p.inspect(); await pause(); assert.deepEqual(p.sent(), [], name); if (!name.includes("route")) goOn(p); ask(p); await pause(); }])),
    "new document": async p => { p.navigate("/password"); await pause(); assert.deepEqual(p.sent(), [], "a page that only starts to load"); p.leave(); }, "new document that unloads at once": p => { p.navigate("/password"); p.leave(); },
    "same address again": p => { p.navigate("/login", {type: "replace"}); p.leave(); },
    password: p => { p.inputs.push(p.field({type: "password"})); p.inspect(); },
    "password focused at once": p => { const password = p.passwordStep(); p.scope.document.activeElement = password; p.dispatch("focusin", password); }};
  const acts = {
    "cancelled submit": [{}, p => { p.on.submit = event => event.preventDefault(); p.enter(); }],
    "script button": [{button: {type: "button"}, outside: true}, p => p.click()],
    "script Enter": [{button: {type: "button"}, outside: true}, p => p.enter()],
    "script button that disables and clears the field": [{button: {type: "button"}}, p => { p.on.click = () => { p.input.disabled = true; p.input.value = ""; }; p.click(); }],
    "cancelled click that submits": [{}, p => { p.on.click = event => { event.preventDefault(); p.input.disabled = true; p.submit(null); }; p.on.submit = event => event.preventDefault(); p.click(); }],
  };
  for (const [name, [options, act]] of Object.entries(acts)) for (const [how, move] of Object.entries(moves)) {
    const p = step1Page(options); p.type("ann@example.com"); act(p); await pause();
    assert.deepEqual(p.sent(), [], `${name} is not enough`);
    await move(p); await pause();
    assert.deepEqual(p.sent(), ["ann@example.com"], `${name}, ${how}`);
    const actions = p.requests.map(r => r.action).filter(action => ["remember-step1-username", "automatic-login", "open-inline"].includes(action));
    assert.equal(actions[0], "remember-step1-username", `${name}, ${how}`);
    p.scope.__vaultInline.dispose();
  }
});
test("Enter or a press that submits nothing never records", async () => {
  const none = {
    "Enter whose default click is cancelled": p => { p.on.click = event => event.preventDefault(); p.enter(); },
    "press that is cancelled": p => { p.on.click = event => event.preventDefault(); p.click(); },
    "submit that is cancelled, then nothing": p => { p.on.submit = event => event.preventDefault(); p.enter(); p.expire(); },
    "Enter without a form action": p => { p.next.type = "button"; p.enter(); p.expire(); },
    "typing without submitting": () => {},
    "typing on after a cancelled submit": p => { p.on.submit = event => event.preventDefault(); p.enter(); p.type("ann@example.co"); },
    "another key": p => { p.next.type = "button"; p.enter(); p.dispatch("keydown", p.input, {key: "Tab"}); },
    "another control": p => { p.next.type = "button"; p.enter(); p.click(p.node({tag: "a", textContent: "Help"})); },
    "Enter with a modifier": p => { p.next.type = "button"; p.enter({metaKey: true}); p.enter({shiftKey: true}); },
    "Enter in a composition": p => { p.next.type = "button"; p.enter({isComposing: true}); },
    "Enter in another field": p => { p.next.type = "button"; p.dispatch("keydown", p.next, {key: "Enter"}); },
    "an empty link target": async p => { p.next.type = "button"; p.click(); p.navigate("#", {sameDocument: true}); await pause(); p.expire(); },
    "a cancelled navigation": async p => { p.next.type = "button"; p.click(); p.navigate("/password", {cancel: true}); await pause(); p.expire(); },
    "a download": async p => { p.next.type = "button"; p.click(); p.navigate("/file", {downloadRequest: ""}); await pause(); p.expire(); },
    "another site": p => { p.next.type = "button"; p.click(); p.navigate("https://attacker.invalid/"); },
    "a redraw of the same field": p => { p.next.type = "button"; p.enter(); p.input.isConnected = false; p.inputs.push(p.field({type: "email", autocomplete: "username", value: p.input.value})); p.inspect(); p.expire(); },
  };
  for (const [name, act] of Object.entries(none)) {
    const p = step1Page(); p.type("ann@example.com"); await act(p);
    assert.deepEqual(await settled(p), [], name); p.scope.__vaultInline.dispose();
  }
});
test("only the text the user typed counts, and only from trusted events", async () => {
  const press = p => { p.enter(); p.click(); p.submit(); };
  const cases = {
    "script text": p => { p.input.value = "other@example.com"; press(p); },
    "script text with an event": p => { p.type("other@example.com", {isTrusted: false}); press(p); },
    "script event for the same text": p => { p.dispatch("input", p.input, {isTrusted: false}); press(p); },
    "script text while submitting": p => { p.on.submit = () => { p.input.value = "other@example.com"; }; p.enter(); },
    "script text after a handled submit": p => { p.on.submit = event => { event.preventDefault(); p.input.value = "other@example.com"; }; p.enter(); },
    "field emptied for a real submit": p => { p.on.submit = () => { p.input.value = ""; }; p.enter(); },
    "untrusted events": p => { p.enter({isTrusted: false}); p.click(p.next, {isTrusted: false}); p.submit(p.next, {isTrusted: false}); },
    "a cleared field": p => { p.type(""); press(p); },
    "a Vault fill": p => { p.scope.__vaultInline.forgetStep1(); p.submit(); },
    "a Vault fill during a submission": p => { p.on.submit = event => event.preventDefault(); p.enter(); p.scope.__vaultInline.forgetStep1(); },
    "a restored page": p => { p.leave(); press(p); },
  };
  for (const [name, act] of Object.entries(cases)) {
    const p = step1Page(); p.type("ann@example.com"); act(p);
    assert.deepEqual(await settled(p), [], name); p.scope.__vaultInline.dispose();
  }
});
test("only a same-site page that asks for one username is step 1", async () => {
  const email = {type: "email", autocomplete: "username", value: "second@example.com"};
  const cases = {
    "password field": [{extra: [{type: "password"}]}], "new password field": [{extra: [{type: "password", autocomplete: "new-password"}]}],
    "code field": [{extra: [{type: "text", autocomplete: "one-time-code", name: "code"}]}], "second username": [{extra: [email]}],
    "cross-origin form": [{form: {action: "https://attacker.invalid/collect"}}], "GET form": [{form: {method: "get"}}], "HTTP form": [{form: {action: "http://example.com/session"}}],
    "button to another site": [{button: {attrs: {formaction: "yes"}, formAction: "https://attacker.invalid"}}],
    "invalid text": [{}, p => { p.input.valid = false; }], "too long": [{}, p => p.type("é".repeat(129))], "blank": [{}, p => p.type("  ")],
    "no longer a username field": [{}, p => { p.input.type = "text"; p.input.autocomplete = "off"; p.input.name = "q"; }],
  };
  for (const label of ["Create account", "Continue with Google", "Forgot email?"]) cases[label] = [{button: {textContent: label}}];
  for (const [name, [options, change]] of Object.entries(cases)) for (const act of ["enter", "click", "submit"]) {
    const p = step1Page(options); p.type("ann@example.com"); change?.(p); p[act]();
    assert.deepEqual(await settled(p), [], `${name}, ${act}`); p.scope.__vaultInline.dispose();
  }
  // Without a submit event, Enter alone must refuse a form that leaves the site.
  for (const form of [{action: "https://attacker.invalid/collect"}, {method: "get"}]) {
    const p = step1Page({form, button: {type: "button"}, outside: true}); p.type("ann@example.com"); p.enter();
    assert.deepEqual(await settled(p), [], JSON.stringify(form)); p.scope.__vaultInline.dispose();
  }
  // Script buttons need a clear, usable Next.
  for (const button of [{textContent: "Help"}, {disabled: true}, {attrs: {"aria-disabled": "true"}}, {style: {display: "none"}}]) {
    const p = step1Page({button: {type: "button", ...button}}); p.type("ann@example.com"); p.click();
    assert.deepEqual(await settled(p), [], JSON.stringify(button)); p.scope.__vaultInline.dispose();
  }
  const p = step1Page({extra: [{...email, value: ""}]}); p.type("é".repeat(128)); p.enter(); await pause();
  assert.deepEqual(p.sent(), ["é".repeat(128)], "an empty second field and the longest text are fine"); p.scope.__vaultInline.dispose();
});

test("Enter or a press that did nothing is not recorded when the user reloads the page or goes back", async () => {
  const acts = {
    "Enter without a handler": p => { p.next.type = "button"; p.enter(); },
    "Enter that the page consumed": p => { p.on.keydown = event => event.preventDefault(); p.enter(); },
    "Enter whose default click is cancelled": p => { p.on.click = event => event.preventDefault(); p.enter(); },
    "press without a handler": p => { p.next.type = "button"; p.click(); },
    "cancelled submit": p => { p.on.submit = event => event.preventDefault(); p.enter(); },
  };
  const leaves = {
    "Reload or Back to another page": p => p.leave(),
    "Reload, while the page hides its form": async p => { p.unload(); p.input.style = {...p.input.style, display: "none"}; p.inspect(); await pause(); p.leave(); },
    "Back to another page that is reported": p => { p.navigate("/start", {type: "traverse"}); p.leave(); },
    "Back within the page": p => { p.navigate("/start", {type: "traverse", sameDocument: true}); p.passwordStep(); p.inspect(); },
  };
  for (const [act, start] of Object.entries(acts)) for (const [how, leave] of Object.entries(leaves)) {
    const p = step1Page(); p.type("ann@example.com"); start(p); await pause(); p.inspect(); // Seconds later, well before it expires.
    await leave(p); await pause(); assert.deepEqual(p.sent(), [], `${act}, ${how}`); p.scope.__vaultInline.dispose();
  }
  // The page's own navigation after the same key still counts, once.
  for (const move of [p => p.navigate("/password"), p => p.navigate(p.location.href, {type: "reload"})]) for (const unload of [false, true]) {
    const p = step1Page(); p.on.keydown = event => event.preventDefault(); p.type("ann@example.com"); p.enter(); await pause();
    move(p); if (unload) { p.unload(); p.input.style = {...p.input.style, display: "none"}; p.inspect(); }
    await pause(); p.leave(); assert.deepEqual(p.sent(), ["ann@example.com"]); p.scope.__vaultInline.dispose();
  }
  const q = step1Page(); q.next.type = "button"; q.type("ann@example.com"); assert.equal(q.windowEvents.has("beforeunload"), false);
  q.enter(); assert.equal(q.windowEvents.has("beforeunload"), true); q.expire(); assert.equal(q.windowEvents.has("beforeunload"), false, "only while it matters");
  q.scope.__vaultInline.dispose();
});
test("a form that the browser sends by GET is not recorded, whatever its method said before", async () => {
  const query = "/session?email=ann%40example.com", late = value => p => { p.on.submit = () => { p.form.method = value; }; };
  const cases = {"no method": [{form: {method: undefined}}], "invalid method": [{form: {method: "put"}}],
    "changed to GET": [{}, late("get")], "method removed": [{}, late(undefined)],
    "changed action": [{}, p => { p.on.submit = () => { p.form.action = "https://attacker.invalid/"; }; }],
    "no method, though the page shows step 2 meanwhile": [{form: {method: undefined}}, p => { p.on.submit = () => { const password = p.passwordStep(); p.scope.document.activeElement = password; p.dispatch("focusin", password); }; }],
    "GET button": [{}, p => { p.on.submit = () => { p.next.attrs.formmethod = "get"; }; }]};
  for (const [name, [options, change]] of Object.entries(cases)) for (const act of ["enter", "click", "submit"]) for (const how of ["submit", "navigation", "pagehide"]) {
    const p = step1Page(options); p.type("ann@example.com"); change?.(p); p[act]();
    if (how === "navigation") p.navigate(query, {userInitiated: true}); // Before Vault's own decision.
    if (how === "pagehide") p.leave();
    assert.deepEqual(await settled(p), [], `${name}, ${act}, ${how}`); p.scope.__vaultInline.dispose();
  }
  // form.submit() sends no submit event.
  const q = step1Page({form: {method: undefined}, button: {type: "button"}}); q.type("ann@example.com"); q.click(); q.navigate(query);
  assert.deepEqual(await settled(q), []); q.scope.__vaultInline.dispose();
  // A field without a name is not in the query. The form's other controls are.
  for (const [names, to, sent] of [[["next"], "/session?next=1", []], [[], "/session?", []], [["next"], "/session?step=2", ["ann@example.com"]], [[], "/session", ["ann@example.com"]]]) {
    const p = step1Page({form: {method: undefined}, button: {type: "button"}, extra: names.map(name => ({type: "hidden", name, value: "1"}))});
    p.input.name = ""; p.input.id = "email"; p.type("ann@example.com"); p.click(); p.navigate(to); await pause(); p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, to); p.scope.__vaultInline.dispose();
  }
  // POST, also at the last moment, and forms without a method that a script handles, still count.
  for (const [options, change, move] of [[{form: {method: undefined}}, late("post")], [{form: {method: "POST"}}],
    [{form: {method: undefined}}, p => { p.on.submit = event => event.preventDefault(); }, p => p.passwordStep()],
    [{form: {method: undefined}}, p => { p.on.submit = event => event.preventDefault(); }, p => { p.navigate("/password?step=2"); p.leave(); }],
    [{form: {method: undefined}}, p => { p.on.submit = event => event.preventDefault(); }, p => { p.navigate("/password?login_hint=ann@example.com", {sameDocument: true}); ask(p); }],
    [{form: {method: undefined}}, p => { p.on.submit = event => { event.preventDefault(); p.scope.document.activeElement = p.passwordStep(); p.dispatch("focusin", p.scope.document.activeElement); }; }]]) {
    const p = step1Page(options); p.type("ann@example.com"); change?.(p); p.enter(); await pause(); move?.(p); p.inspect(); await pause();
    assert.deepEqual(p.sent(), ["ann@example.com"]); p.scope.__vaultInline.dispose();
  }
});
test("a secret field that is on screen, though disabled or read-only, means this is not step 1", async () => {
  // A collapsed section: it has no height, and cuts off what is in it.
  const folded = {tagName: "DIV", style: {display: "block", visibility: "visible", opacity: "1", overflowX: "hidden", overflowY: "hidden"},
    getBoundingClientRect: () => ({left: 0, top: 0, right: 400, bottom: 0}), querySelectorAll: () => [], parentElement: null};
  const none = {display: "none", visibility: "visible", opacity: "1"};
  const code = {type: "text", autocomplete: "one-time-code", name: "code"}, digit = {type: "text", inputMode: "numeric", maxLength: 1};
  const digits = extra => Array.from({length: 6}, (_, i) => ({...digit, ...extra, getBoundingClientRect: () => ({x: i * 40, y: 60, left: i * 40, top: 60, width: 30, height: 30, right: i * 40 + 30, bottom: 90})}));
  const secrets = {password: [{type: "password"}], "new password": [{type: "password", autocomplete: "new-password"}], code: [code], "code by name": [{type: "text", name: "otp"}], "split code": digits({})};
  for (const [name, extra] of Object.entries(secrets)) for (const state of [{disabled: true}, {readOnly: true}, {disabled: true, attrs: {"aria-hidden": "true"}}]) for (const act of ["enter", "click", "submit"]) {
    const p = step1Page({extra: extra.map(values => ({...values, ...state}))}); p.type("ann@example.com"); p.on.submit = event => event.preventDefault(); p[act]();
    p.inputs.slice(1).forEach(el => { el.disabled = el.readOnly = false; }); // Next enables what was there all along.
    assert.deepEqual(await settled(p), [], `${name}, ${JSON.stringify(state)}, ${act}`); p.scope.__vaultInline.dispose();
  }
  for (const extra of Object.values(secrets)) for (const hidden of [{style: none}, {getClientRects: () => []}, {parentElement: folded},
    {getBoundingClientRect: () => ({left: -9999, top: 0, width: 200, height: 30, right: -9799, bottom: 30})}, {getBoundingClientRect: () => ({left: 0, top: 0, width: 1, height: 1, right: 1, bottom: 1})},
    {style: {...none, display: "block", clipPath: "inset(50%)"}}]) for (const act of ["enter", "click"]) {
    const p = step1Page({extra: extra.map(values => ({...values, ...hidden, disabled: true}))}); p.type("ann@example.com"); p[act](); await pause();
    assert.deepEqual(p.sent(), ["ann@example.com"], JSON.stringify(hidden)); p.scope.__vaultInline.dispose();
  }
});

for (const safari of [false, true]) test(`a form in an open shadow root is recorded once, though its submit event loses its target (${safari ? "Safari" : "Chrome"})`, async () => {
  const cancel = p => { p.on.submit = event => event.preventDefault(); };
  for (const act of ["enter", "click", "submit"]) for (const leave of [null, "leave", "unload"]) {
    const p = step1Page({safari, shadow: true}); await pause(); p.type("ann@example.com"); p[act](); if (leave) p[leave]();
    assert.deepEqual(await settled(p), ["ann@example.com"], `${act}, ${leave}`); p.scope.__vaultInline.dispose();
    for (const [name, options, change] of [["late GET", {}, p => { p.on.submit = () => { p.form.method = "get"; }; }], ["no method", {form: {method: undefined}}]]) {
      const q = step1Page({safari, shadow: true, ...options}); await pause(); q.type("ann@example.com"); change?.(q); q[act](); if (leave) q[leave]();
      assert.deepEqual(await settled(q), [], `${name}, ${act}, ${leave}`); q.scope.__vaultInline.dispose();
    }
    const r = step1Page({safari, shadow: true}); await pause(); r.type("ann@example.com"); cancel(r); r[act](); await pause(); if (leave === "unload") r.unload();
    r.leave(); await pause(); assert.deepEqual(r.sent(), [], `cancelled, ${act}, ${leave}`);
    // The page left in order: nothing typed is kept for a page that comes back.
    r.on.submit = null; r.submit(); assert.deepEqual(await settled(r), []); r.scope.__vaultInline.dispose();
  }
  const p = step1Page({safari, shadow: true}); await pause(); p.type("ann@example.com"); cancel(p); p.enter(); await pause(); p.passwordStep(); p.inspect(); await pause();
  assert.deepEqual(p.sent(), ["ann@example.com"], "a cancelled submit that leads to step 2"); p.scope.__vaultInline.dispose();
});

test("step 2 that a handler shows is judged only after the browser had its turn with the form", async () => {
  // The handler hides the username, shows and focuses a password field, and may still do more.
  const cover = p => { p.input.style = {...p.input.style, display: "none"}; const password = p.field({type: "password", autocomplete: "current-password"});
    p.inputs.push(password); p.scope.document.activeElement = password; p.dispatch("focusin", password); };
  const cases = {
    "submit, no method": [{form: {method: undefined}}, "submit", () => {}, []], "submit, POST": [{}, "submit", () => {}, ["ann@example.com"]],
    "submit, then GET": [{}, "submit", p => { p.form.method = "get"; }, []], "submit, cancelled last": [{form: {method: undefined}}, "submit", (p, event) => event.preventDefault(), ["ann@example.com"]],
    "click, no method": [{form: {method: undefined}}, "click", () => {}, []], "click, POST": [{}, "click", () => {}, ["ann@example.com"]],
    "click, cancelled last": [{}, "click", (p, event) => event.preventDefault(), []],
    "script button": [{button: {type: "button"}}, "click", () => {}, ["ann@example.com"]],
    "keydown, no method": [{form: {method: undefined}}, "keydown", () => {}, []], "keydown, POST": [{}, "keydown", () => {}, ["ann@example.com"]],
    "keydown, cancelled last": [{}, "keydown", (p, event) => event.preventDefault(), ["ann@example.com"]],
  };
  for (const [name, [options, type, then, sent]] of Object.entries(cases)) for (const act of {keydown: ["enter"], click: ["click", "enter"], submit: ["click", "enter", "submit"]}[type]) {
    if (options.button && act === "enter") continue;
    const p = step1Page(options); p.type("ann@example.com"); p.on[type] = event => { cover(p); p.inspect(); assert.deepEqual(p.sent(), [], "not while the handler runs"); then(p, event); };
    p[act](); await pause(); p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, `${name}, ${act}`);
    const actions = p.requests.map(r => r.action).filter(action => ["remember-step1-username", "automatic-login", "open-inline"].includes(action));
    if (sent.length) assert.equal(actions[0], "remember-step1-username", `${name}, ${act}: step 2 waits for step 1`);
    p.scope.__vaultInline.dispose();
  }
});
test("a handler that navigates at once is recorded, though the page unloads while it runs", async () => {
  for (const type of ["keydown", "click", "submit"]) for (const [to, sent] of [["/password", ["ann@example.com"]], ["https://attacker.invalid/", []]]) {
    const p = step1Page({button: {type: type === "submit" ? "submit" : "button"}}); p.type("ann@example.com");
    p.on[type] = event => { if (type !== "click") event.preventDefault(); p.navigate(to); p.unload(); p.input.style = {...p.input.style, display: "none"}; };
    p[type === "click" ? "click" : "enter"](); await pause(); p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, `${type}, ${to}`); p.scope.__vaultInline.dispose();
  }
  // A Reload while a handler still runs proves nothing.
  const p = step1Page({button: {type: "button"}}); p.type("ann@example.com"); p.on.click = () => { p.unload(); p.input.style = {...p.input.style, display: "none"}; };
  p.click(); p.inspect(); await pause(); p.inspect(); p.leave(); await pause(); assert.deepEqual(p.sent(), []); p.scope.__vaultInline.dispose();
});
test("a script that sends a form by GET is recognized by the navigation, not by the form's method or the event's data", async () => {
  const other = {tagName: "FORM"}, button = {tagName: "BUTTON", form: other}, data = {};
  const cases = [
    ["the name in another control", {extra: [{type: "hidden", name: "login"}]}, "/session?login=ann%40example.com", {}, []],
    ["the method restored in between", {}, "/session?email=ann%40example.com", {formData: data}, []],
    ["another form", {}, "/other?q=ann%40example.com", {sourceElement: other}, []], ["a button of another form", {}, "/other?q=ann%40example.com", {sourceElement: button}, []],
    ["another form by POST", {}, "/other", {sourceElement: other, formData: data}, ["ann@example.com"]],
    ["POST", {}, "/session", {formData: data}, ["ann@example.com"]],
    ["POST to an address with a query of a control's name", {form: {action: "https://example.com/session?next=1"}, extra: [{type: "hidden", name: "next"}]}, "/session?next=1", {formData: data}, ["ann@example.com"]],
    ["a script's own address", {}, "/session?step=2", {}, ["ann@example.com"]], ["a link", {}, "/password?email=ann", {sourceElement: {tagName: "A"}}, ["ann@example.com"]],
  ];
  for (const [name, options, to, init, sent] of cases) for (const leave of [false, true]) {
    const p = step1Page({...options, button: {type: "button"}}); p.type("ann@example.com"); p.click(); p.navigate(to, init); if (leave) p.leave();
    await pause(); p.leave(); await pause(); assert.deepEqual(p.sent(), sent, name); p.scope.__vaultInline.dispose();
  }
});

test("the browser's own navigation decides about a form it sends, not what the page shows or hides meanwhile", async () => {
  const react = "javascript:throw new Error('React form unexpectedly submitted.')", stop = p => { p.listeners.delete("submit"); };
  const cover = p => { p.input.style = {...p.input.style, display: "none"}; p.inputs.push(p.field({type: "password"})); };
  const cases = {
    "POST": [{}, null, ["ann@example.com"]], "POST, step 2 shown": [{}, p => { p.on.submit = () => cover(p); }, ["ann@example.com"]],
    "no method, step 2 shown": [{form: {method: undefined}}, p => { p.on.submit = () => cover(p); }, []],
    "React action without a method": [{form: {method: undefined, action: react}}, null, []], "React action by GET": [{form: {method: "bogus", action: react}}, null, []],
    "React action, handled": [{form: {method: undefined, action: react}}, p => { p.on.submit = event => { event.preventDefault(); cover(p); }; }, ["ann@example.com"]],
    "dialog, nothing sent": [{form: {method: "dialog"}}, null, []], "dialog, step 2 shown": [{form: {method: "dialog"}}, p => { p.on.submit = () => cover(p); }, ["ann@example.com"]],
    "hidden submit event, no method, not yet sent": [{form: {method: undefined}, quiet: true}, p => { stop(p); p.on.click = () => cover(p); }, []],
    // The page keeps the submit event from Vault. The click of its button is known.
    "hidden submit event, no method": [{form: {method: undefined}}, p => { stop(p); p.on.click = () => cover(p); }, []],
    "hidden submit event, POST": [{}, p => { stop(p); p.on.click = () => cover(p); }, ["ann@example.com"]],
    "POST into another frame": [{form: {target: "sink"}, quiet: true}, null, ["ann@example.com"]], "no method, into another frame": [{form: {target: "sink", method: undefined}, quiet: true}, p => { p.on.submit = () => cover(p); }, []],
  };
  for (const [name, [options, change, sent]] of Object.entries(cases)) for (const sendsLater of [false, true]) for (const act of ["enter", "click"]) {
    const p = step1Page({...options, sendsLater}); p.type("ann@example.com"); change?.(p); p[act](); await pause(); p.inspect(); await pause(); p.unload(); p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, `${name}, ${act}, later=${sendsLater}`); p.scope.__vaultInline.dispose();
  }
  // GET as the browser sent it, although the form says POST again when Vault looks.
  for (const act of ["enter", "click", "submit"]) {
    const p = step1Page(); p.type("ann@example.com"); p.on.submit = () => { p.form.method = "get"; setTimeout(() => { p.form.method = "post"; }, 0); };
    p.listeners.set("submit", (original => event => { original(event); })(p.listeners.get("submit"))); p[act](); p.form.method = "post"; await pause(); p.leave(); await pause();
    assert.deepEqual(p.sent(), [], `restored, ${act}`); p.scope.__vaultInline.dispose();
  }
  // A temporary form is gone when its navigation starts; the name is in the address.
  for (const [to, options, sent] of [["/other?q=ann%40example.com", {}, []], ["/other?q=+ann%40example.com+", {}, []], ["/other?q=ann%40example.com", {sameDocument: true}, ["ann@example.com"]], ["/other?q=1", {}, ["ann@example.com"]]]) {
    const p = step1Page({button: {type: "button"}}); p.type(" ann@example.com "); p.click(); p.navigate(to, options); await pause(); if (options.sameDocument) { assert.deepEqual(p.sent(), []); ask(p); p.inspect(); await pause(); } p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, to); p.scope.__vaultInline.dispose();
  }
  // Until the navigation starts, nothing is recorded, and without one nothing is.
  const p = step1Page({quiet: true}); p.type("ann@example.com"); p.enter(); await pause(); cover(p); p.inspect(); await pause(); assert.deepEqual(p.sent(), []);
  p.navigate("/session", {formData: {}}); await pause(); assert.deepEqual(p.sent(), ["ann@example.com"]); p.scope.__vaultInline.dispose();
});

const unchecked = {type: "checkbox", name: "agree", valid: false};
const showStep2 = p => { p.input.style = {...p.input.style, display: "none"}; p.inputs.push(p.field({type: "password"})); };
// Several inspections, as on a page that stays, then the end of the page.
const linger = async p => { for (let i = 0; i < 3; i++) { p.inspect(); await pause(); } p.unload(); p.leave(); await pause(); return p.sent(); };
test("a press that the browser does not turn into a submission is no step 1", async () => {
  // Each case has its own page, so all of them run at once.
  await Promise.all(["click", "enter"].flatMap(act => ["sink", "_blank", undefined].flatMap(target => [[], [{name: "sink"}], [{name: "sink", blank: true}]].map(async frames => {
    const p = step1Page({form: {target}, extra: [unchecked], frames, quiet: true}); p.type("ann@example.com"); p[act]();
    assert.deepEqual(await linger(p), [], `unchecked, ${act}, ${target}`); p.scope.__vaultInline.dispose();
    for (const [name, options] of [["checked", {extra: [{...unchecked, valid: true}]}], ["not validated", {extra: [unchecked], form: {target, noValidate: true}}]]) {
      const q = step1Page({form: {target}, frames, quiet: true, ...options}); q.type("ann@example.com"); q[act](); await pause();
      // This window and a frame with an address report the navigation. The others never do.
      if (target === undefined || (target === "sink" && frames[0] && !frames[0].blank)) q.navigate("/session", {formData: {}, sourceElement: q.next, ...(target ? {frame: "sink"} : {})});
      assert.deepEqual(await linger(q), ["ann@example.com"], `${name}, ${act}, ${target}`); q.scope.__vaultInline.dispose();
    }
  }))));
  // The press turns its own submission off and the page shows step 2 by itself.
  const offs = {"disables itself": p => { p.next.disabled = true; }, "is no submit button any more": p => { p.next.type = "button"; }, "leaves the page": p => { p.next.isConnected = false; },
    "makes the form invalid": p => { p.inputs.push(p.field(unchecked)); }};
  await Promise.all(Object.entries(offs).flatMap(([name, off]) => ["click", "enter"].flatMap(act => [undefined, "post"].map(async method => {
    const p = step1Page({form: {method}}); p.type("ann@example.com"); p.on.click = () => { off(p); showStep2(p); }; p[act]();
    assert.deepEqual(await linger(p), ["ann@example.com"], `${name}, ${act}, ${method}`); p.scope.__vaultInline.dispose();
    const q = step1Page({form: {method}}); q.type("ann@example.com"); q.on.click = () => off(q); q[act]();
    assert.deepEqual(await linger(q), [], `${name}, nothing shown, ${act}, ${method}`); q.scope.__vaultInline.dispose();
  }))));
  // Vault reads the form's state without telling the page, which would show its errors again.
  const p = step1Page({extra: [unchecked]}); let asked = 0; p.inputs[1].checkValidity = () => { asked++; return false; };
  p.type("ann@example.com"); p.click(); await linger(p); assert.equal(asked, 0); p.scope.__vaultInline.dispose();
});
test("another frame's own navigation is no step 1; the username's form sent into a frame is", async () => {
  const acts = {"consumed Enter": p => { p.on.keydown = event => event.preventDefault(); p.enter(); }, "no-op press": p => { p.next.type = "button"; p.click(); }, "cancelled submit": p => { p.on.submit = event => event.preventDefault(); p.enter(); }};
  const moves = [["/frame?1", {sameDocument: true, type: "replace"}], ["/frame/next", {sameDocument: true}], ["/other", {}], ["/other", {type: "reload"}], ["/start", {type: "traverse"}], ["/find?q=1", {sourceElement: {tagName: "FORM"}}], ["/other", {formData: {}, sourceElement: {tagName: "FORM"}}]];
  for (const [name, act] of Object.entries(acts)) for (const [to, init] of moves) {
    const p = step1Page({frames: [{name: "side"}]}); p.type("ann@example.com"); act(p); await pause(); p.navigate(to, {...init, frame: "side"}); await pause(); p.navigate(to, {...init, frame: "side"});
    // It does not end the attempt either.
    await pause(); assert.deepEqual(p.sent(), [], `${name}, ${to}`); p.navigate("/password"); p.leave(); await pause(); assert.deepEqual(p.sent(), ["ann@example.com"], `${name}, ${to}, then the page`);
    p.scope.__vaultInline.dispose();
  }
  const data = {}, cases = [
    ["POST", "/session", {formData: data}, ["ann@example.com"]], ["GET", "/session?email=ann%40example.com", {}, []], ["GET, method restored", "/session?email=ann%40example.com", {formData: data}, []],
    ["a route of the receiving frame", "/frame?1", {sameDocument: true}, null], ["the receiving frame's own page", "/other", {own: true}, null],
  ];
  for (const [name, to, {own, ...init}, sent] of cases) for (const target of ["sink", undefined]) {
    if (sent === null && target === undefined) continue;
    const p = step1Page({form: {target}, button: {type: "button"}, frames: [{name: "sink"}]}); p.type("ann@example.com"); p.click(); await pause();
    p.navigate(to, {...init, frame: "sink", sourceElement: own || init.sameDocument ? null : p.form}); await pause(); showStep2(p);
    assert.deepEqual(await linger(p), sent ?? ["ann@example.com"], `${name}, ${target}`); p.scope.__vaultInline.dispose();
  }
  // Listeners exist only while an attempt is pending.
  const p = step1Page({frames: [{name: "side"}], button: {type: "button"}}); p.type("ann@example.com"); assert.equal(p.children.side.events.size, 0);
  p.click(); assert.equal(p.children.side.events.size, 2); p.expire(); assert.equal(p.children.side.events.size, 0); assert.equal(p.windowEvents.has("navigate"), false); p.scope.__vaultInline.dispose();
});
test("a form that a script sends by GET into a frame, or while it shows step 2, is not recorded", async () => {
  for (const [name, frames, reports] of [["a page", [{name: "sink"}], true], ["a blank frame", [{name: "sink", blank: true}], false], ["a window Vault cannot reach", [], false]]) for (const sendsLater of [false, true]) {
    const p = step1Page({form: {method: undefined, target: "sink"}, frames}); p.type("ann@example.com");
    p.on.submit = event => { event.preventDefault(); const send = () => { if (reports) p.navigate("/session?email=ann%40example.com", {frame: "sink", sourceElement: p.form}); }; if (sendsLater) setTimeout(send, 0); else send(); showStep2(p); };
    p.enter(); assert.deepEqual(await linger(p), [], `${name}, later=${sendsLater}`); p.scope.__vaultInline.dispose();
  }
  for (const init of [{}, {formData: {}}]) {
    const p = step1Page({button: {type: "button"}}); p.type("ann@example.com"); p.on.click = () => { showStep2(p); setTimeout(() => p.navigate("/session?email=ann%40example.com", {...init, sourceElement: p.form}), 0); };
    p.click(); assert.deepEqual(await linger(p), []); p.scope.__vaultInline.dispose();
  }
  // By POST a form goes to its own address, also when that names the user.
  for (const options of [{form: {action: "https://example.com/session?login_hint=ann%40example.com"}}, {form: {action: "https://example.com/session?login_hint=ann%40example.com#top"}}, {button: {attrs: {formaction: "yes"}, formAction: "https://example.com/session?login_hint=ann%40example.com"}}]) {
    const p = step1Page(options); p.type("ann@example.com"); p.enter(); assert.deepEqual(await linger(p), ["ann@example.com"]); p.scope.__vaultInline.dispose();
  }
});
test("without a submit event, a press never records by itself, and what the page shows then depends on the form", async () => {
  const blank = [{name: "sink", blank: true}], hide = p => { p.listeners.delete("submit"); };
  const cases = [
    ["POST into a blank frame, hidden event", {form: {target: "sink"}, frames: blank}, hide, []],
    ["no method, not validated, hidden event, step 2", {form: {method: undefined, noValidate: true}, extra: [unchecked]}, p => { hide(p); p.on.click = () => showStep2(p); }, []],
    ["no method, aimed at a frame Vault hears, handled", {form: {method: undefined, target: "sink"}, frames: [{name: "sink"}]}, p => { p.on.submit = event => { event.preventDefault(); showStep2(p); }; }, ["ann@example.com"]],
    // An older browser does not name the element that started the navigation.
    ["POST heard in the receiving frame, no source", {form: {target: "sink"}, button: {type: "button"}, frames: [{name: "sink"}]}, p => { p.on.click = () => p.navigate("/session", {frame: "sink", formData: {}}); }, ["ann@example.com"]],
    ["another document shows a password", {button: {type: "button"}}, p => { p.on.click = () => p.inputs.push(p.field({type: "password", ownerDocument: {}})); }, []],
  ];
  await Promise.all(cases.flatMap(([name, options, change, sent]) => ["click", "enter"].map(async act => {
    if (options.button && act === "enter") return;
    const p = step1Page({quiet: true, ...options}); p.type("ann@example.com"); change(p); p[act]();
    assert.deepEqual(await linger(p), sent, `${name}, ${act}`); p.scope.__vaultInline.dispose();
  })));
});

test("a username that is gone, or a new route, waits for what the page does next, however long and whatever the user does", async () => {
  const hide = p => { p.input.style = {...p.input.style, display: "none"}; }, remove = p => { p.input.isConnected = false; }, route = p => p.navigate("/login/next", {sameDocument: true, type: "replace"});
  const busy = async p => { for (let i = 0; i < 4; i++) { p.inspect(); await pause(); } }, ann = ["ann@example.com"];
  const get = p => p.navigate("/session?email=ann%40example.com", {sourceElement: p.form}), wait = p => p.expire(), other = p => p.click(p.node({tag: "button", type: "button", textContent: "Use a password"}));
  const user = {nothing: () => {}, "a key": goOn, Enter: p => p.dispatch("keydown", p.next, {key: "Enter"}), "a press": other, "ten seconds": wait, "all of it": p => { goOn(p); wait(p); other(p); }};
  const then = {
    "sends it by GET": [get, []], "sends it by GET, method restored": [p => p.navigate("/session?email=ann%40example.com", {sourceElement: p.form, formData: {}}), []], "opens a page with the name": [p => p.navigate("/password?user=ANN%40Example.com"), []],
    "is reloaded": [p => { p.unload(); p.leave(); }, []], "goes back": [p => p.navigate("/start", {type: "traverse", sameDocument: true}), []], "stays like that": [() => {}, []],
    "asks for a password": [ask, ann], "asks for a code": [p => p.inputs.push(p.field({type: "text", autocomplete: "one-time-code"})), ann], "opens a page": [p => { p.navigate("/password"); p.leave(); }, ann], "sends it by POST": [p => p.navigate("/session", {sourceElement: p.form, formData: {}}), ann],
  };
  // A POST can still become a GET, and a page without a form can build one.
  const pages = {"no method": {form: {method: undefined}}, POST: {}, "no form": {button: {type: "button"}, outside: true, formless: true}};
  await Promise.all(Object.entries(pages).flatMap(([page, options]) => [hide, remove, route].flatMap(gone => Object.entries(user).flatMap(([does, act]) => Object.entries(then).map(async ([what, [next, sent]]) => {
    if (gone === route && does !== "nothing") return; // While the username is there, that ends the attempt.
    const p = step1Page(options), name = `${page}, ${gone.name}, ${does}, ${what}`; if (options.formless) p.input.form = null; p.type("ann@example.com");
    p.on.submit = event => { event.preventDefault(); gone(p); }; if (options.formless) p.on.click = event => { if (event.target === p.next) gone(p); };
    p.click(); await busy(p); act(p); await busy(p); assert.deepEqual(p.sent(), [], `${name}: not yet`);
    next(p); await busy(p); assert.deepEqual(p.sent(), sent, name); p.expire(); p.unload(); p.leave(); await pause(); assert.deepEqual(p.sent(), sent, `${name}, the end`); p.scope.__vaultInline.dispose();
  })))));
  // WebKit reports a new route in the middle of the script that then shows step 2.
  { const p = step1Page({form: {method: undefined}}); p.type("ann@example.com"); p.on.submit = event => event.preventDefault(); p.enter(); await busy(p); p.requests.length = 0;
    route(p); p.inspect(); p.passwordStep(); await busy(p); await busy(p); assert.equal(p.requests[0].action, "remember-step1-username"); assert.ok(p.requests.some(r => r.action === "automatic-login")); p.scope.__vaultInline.dispose(); }
  // With the username still there, the user going on ends it, also after a new route.
  for (const act of [goOn, other, wait]) for (const routed of [false, true]) {
    const p = step1Page({form: {method: undefined}}); p.type("ann@example.com"); p.on.submit = event => { event.preventDefault(); if (routed) route(p); }; p.enter(); await busy(p); act(p); ask(p); await busy(p);
    assert.deepEqual(p.sent(), [], `routed=${routed}`); p.scope.__vaultInline.dispose();
  }
  // Another form on the page, such as a choice of how to sign in, does not end it.
  const p = step1Page(); p.type("ann@example.com"); p.on.submit = event => { event.preventDefault(); hide(p); }; p.enter(); await busy(p);
  p.on.submit = event => event.preventDefault(); p.dispatch("submit", {...p.form}, {submitter: null}); await busy(p); ask(p); await busy(p); assert.deepEqual(p.sent(), ann); p.scope.__vaultInline.dispose();
});
test("a next page that a script opens counts once it is there, if nothing went by GET until then", async () => {
  const query = "/session?email=ann%40example.com", ann = ["ann@example.com"], type = p => p.type("ann@example.comz");
  const cases = {
    "it comes": [() => {}, ann], "a key": [goOn, ann], "typing on": [type, ann], "ten seconds": [p => p.expire(), ann], "a press": [p => p.click(p.node({tag: "button", type: "button"})), ann], "the page clears the field": [p => { p.input.value = ""; }, ann],
    "a GET": [p => p.navigate(query, {sourceElement: p.form}), []], "a GET, method restored": [p => p.navigate(query, {sourceElement: p.form, formData: {}}), []], "a GET into a frame": [p => p.navigate(query, {sourceElement: p.form, frame: "sink"}), []],
    "a key, then a GET": [p => { goOn(p); p.navigate(query, {sourceElement: p.form}); }, []], "a second next page": [p => p.navigate("/other"), ann], "another site": [p => p.navigate("https://attacker.invalid/"), []],
    "Reload by the user": [p => p.reload(), []], "Back": [p => p.navigate("/start", {type: "traverse"}), []], "Stop": [(p, stop) => stop.abort(), []], "Stop, then a key": [(p, stop) => { stop.abort(); goOn(p); ask(p); }, []],
    "typing on, then another page": [p => { type(p); p.navigate("/other"); }, []], "typing on, then a password": [p => { type(p); ask(p); }, ann], "a password": [ask, ann], "it becomes a route": [p => p.windowEvents.get("navigatesuccess")(), []], "it becomes a route, then a key": [p => { p.windowEvents.get("navigatesuccess")(); goOn(p); ask(p); }, []],
    "it becomes a route, then a password": [p => { p.windowEvents.get("navigatesuccess")(); ask(p); }, ann], "another route meanwhile": [p => { p.navigate("/login?busy", {sameDocument: true}); p.windowEvents.get("navigatesuccess")(); }, ann], "other text by a script": [p => { p.input.value = "other@example.com"; p.dispatch("input", p.input, {isTrusted: false}); }, []],
  };
  for (const [name, [act, sent]] of Object.entries(cases)) for (const handler of [false, true]) {
    const p = step1Page({form: {method: undefined}, frames: [{name: "sink"}]}), stop = new AbortController(); p.type("ann@example.com");
    const open = () => p.navigate("/password", {signal: stop.signal}); p.on.submit = event => { event.preventDefault(); if (handler) open(); }; p.enter(); if (!handler) { await pause(); open(); }
    await pause(); assert.deepEqual(p.sent(), [], `${name}, too early`); act(p, stop); await pause(); await pause(); p.leave(); await pause(); assert.deepEqual(p.sent(), sent, `${name}, handler=${handler}`); p.scope.__vaultInline.dispose();
  }
});
test("of several navigations at once, a GET with the name decides, and what a script restores is remembered", async () => {
  const query = "/session?email=ann%40example.com", away = [{name: "sink"}], blank = [{name: "sink", blank: true}];
  for (const order of ["GET first", "GET last"]) for (const frame of ["sink", null]) {
    const p = step1Page({form: {method: undefined, target: frame ?? undefined}, frames: away}); p.type("ann@example.com");
    p.on.submit = event => { event.preventDefault(); const moves = [() => p.navigate(query, {frame, sourceElement: p.form}), () => p.navigate("/password")]; for (const move of order === "GET first" ? moves : moves.reverse()) move(); };
    p.enter(); await pause(); p.unload(); p.leave(); await pause(); assert.deepEqual(p.sent(), [], `${order}, ${frame}`); p.scope.__vaultInline.dispose();
  }
  // The form was aimed at a blank frame for a moment.
  for (const [method, sent] of [[undefined, []], ["post", ["ann@example.com"]]]) for (const next of [p => p.navigate("/password"), ask]) {
    const p = step1Page({form: {method}, frames: blank}); p.type("ann@example.com"); p.on.submit = event => { event.preventDefault(); p.form.target = "sink"; p.form.target = undefined; }; p.enter(); await pause(); next(p); await pause();
    p.leave(); await pause(); assert.deepEqual(p.sent(), sent, `${method}`); p.scope.__vaultInline.dispose();
  }
  // form.submit() ignores the target of the button.
  for (const [method, sent] of [[undefined, []], ["post", ["ann@example.com"]]]) {
    const p = step1Page({form: {method, target: "sink"}, button: {attrs: {formtarget: "_self"}}, frames: blank}); p.type("ann@example.com"); p.on.submit = event => event.preventDefault(); p.enter(); await pause(); ask(p); await pause(); await pause();
    assert.deepEqual(p.sent(), sent, `formtarget, ${method}`); p.scope.__vaultInline.dispose();
  }
  // The page has the query of an earlier GET, and so has a form without an action of its own.
  for (const restored of [false, true]) {
    const p = step1Page({form: {action: "https://example.com" + query}, quiet: true}); p.type("ann@example.com"); if (restored) p.on.submit = () => { p.form.method = "get"; p.form.method = "post"; };
    p.enter(); p.navigate(query, {formData: {}, sourceElement: p.next, userInitiated: true}); await pause(); p.leave(); await pause(); assert.deepEqual(p.sent(), restored ? [] : ["ann@example.com"], `restored=${restored}`); p.scope.__vaultInline.dispose();
  }
});
test("a window without navigation events never hides a GET", async () => {
  const blank = [{name: "sink", blank: true}];
  // A script sends the form there, then opens the next page, or a new route with step 2, by itself.
  for (const init of [{}, {sameDocument: true}]) for (const [method, sent] of [[undefined, []], ["post", ["ann@example.com"]]]) {
    const p = step1Page({form: {method, target: "sink"}, frames: blank}); p.type("ann@example.com"); p.on.submit = event => event.preventDefault(); p.enter(); await pause();
    p.navigate("/password", init); if (init.sameDocument) { ask(p); p.inspect(); } await pause(); p.leave(); await pause(); assert.deepEqual(p.sent(), sent, `${method}, ${JSON.stringify(init)}`); p.scope.__vaultInline.dispose();
  }
  // The method is GET as the browser sends the form, and POST again right after.
  for (const shadow of [false, true]) for (const restored of [false, true]) {
    const p = step1Page({form: {target: "sink"}, frames: blank, shadow, quiet: true}); await pause(); p.type("ann@example.com"); if (restored) p.on.submit = () => { p.form.method = "get"; };
    p.submit(); p.form.method = "post"; await pause(); p.leave(); await pause(); assert.deepEqual(p.sent(), restored ? [] : ["ann@example.com"], `shadow=${shadow}`); p.scope.__vaultInline.dispose();
  }
});
test("the last handler decides how a form is sent, and only a proven POST counts where nothing confirms it", async () => {
  const set = method => p => () => { p.form.method = method; }, blank = [{name: "sink", blank: true}], places = ["formSubmit", "rootSubmit", "windowSubmit"];
  const cases = places.flatMap((place, index) => places.slice(index).flatMap(last => [["post", ["ann@example.com"]], ["get", []]].map(([method, sent]) => [place, last, method, sent])));
  await Promise.all(cases.flatMap(([place, last, method, sent]) => [[undefined, []], ["sink", blank], ["sink", [{name: "sink"}]]].flatMap(([target, frames]) => [false, true].map(async shadow => {
    if (shadow && last === "windowSubmit") return;
    // An earlier handler says the opposite, unless it is the same one.
    const p = step1Page({form: {method: method === "post" ? undefined : "post", target}, frames, shadow, quiet: target !== undefined}); await pause(); p.type("ann@example.com");
    if (place !== last) p.on[place] = set(method === "post" ? "get" : "post")(p);
    p.on[last] = set(method)(p); p.enter();
    if (target && !frames[0].blank) p.navigate(method === "post" ? "/session" : "/session?email=ann%40example.com", {frame: "sink", formData: method === "post" ? {} : null, sourceElement: p.form});
    assert.deepEqual(await linger(p), sent, `${place}, ${last}, ${method}, ${target}, shadow=${shadow}`); p.scope.__vaultInline.dispose();
  }))));
  // Sent by GET and restored before Vault can look at the form again.
  for (const [target, frames] of [[undefined, []], ["sink", blank]]) for (const stopped of [false, true]) {
    const p = step1Page({form: {target}, frames, quiet: target !== undefined}); p.type("ann@example.com"); p.on.formSubmit = event => { event.stopped = stopped; p.form.method = "get"; };
    p.submit(); p.form.method = "post"; assert.deepEqual(await linger(p), [], `restored, ${target}, stopped=${stopped}`); p.scope.__vaultInline.dispose();
  }
  // The page ends the event at once, so nothing shows the method it left with. A navigation does.
  for (const [target, frames, sent] of [["sink", blank, []], ["sink", [{name: "sink"}], ["ann@example.com"]], [undefined, [], ["ann@example.com"]]]) {
    const p = step1Page({form: {target}, frames, quiet: true}); p.type("ann@example.com"); p.on.submit = event => { event.silent = true; }; p.submit(); await pause();
    assert.deepEqual(p.sent(), [], `silent, ${target}: not yet`); if (sent.length) p.navigate("/session", {formData: {}, sourceElement: p.form, ...(target ? {frame: "sink"} : {})});
    assert.deepEqual(await linger(p), sent, `silent, ${target}`); p.scope.__vaultInline.dispose();
  }
});
test("how a script sent a form to a blank frame shows in the form's own history, and in the address only where that helps", async () => {
  const site = "https://example.com", query = "/session?email=ann%40example.com", blank = "about:blank", ann = ["ann@example.com"];
  // [address after loading, method, what the script does to it, recorded]
  const cases = [
    // POST all the time: whatever a redirect makes of the address, and before anything has loaded.
    [site + "/session", "post", [], ann], [site + "/done", "post", [], ann], [site + "/done?ok=1", "post", [], ann], [blank, "post", [], ann], ["https://other.example/", "post", [], ann],
    // Never a POST. A redirect takes the query away, also back to the action itself.
    [site + query, undefined, [], []], [site + "/session", undefined, [], []], [site + "/done", undefined, [], []], [blank, undefined, [], []], [site + "/session", "bogus", [], []],
    // GET for a moment, then POST again.
    [site + query, "post", ["get", "post"], []], [site + "/session", "post", ["get", "post"], []], [site + "/done", "post", ["get", "post"], []], [blank, "post", ["get", "post"], []], [site + "/done", undefined, ["post", undefined, "post"], []],
    // Made a POST, before or after it was sent. No address tells which, because a redirect takes the query away.
    [site + query, undefined, ["post"], []], [site + "/session", undefined, ["post"], []], [site + "/done", undefined, ["post"], []], [site + "/done?ok=1", undefined, ["post"], []], [blank, undefined, ["post"], []],
    [site + "/session?step=1", undefined, ["post"], [], site + "/session?step=1"], [site + "/session?step=1", undefined, [], [], site + "/session?step=1"], [site + "/session?step=1", "post", [], ann, site + "/session?step=1"],
  ];
  await Promise.all(cases.map(async ([address, method, changes, sent, action = site + "/session"]) => {
    const p = step1Page({form: {method, action, target: "sink"}, frames: [{name: "sink", blank: true}]}), name = `${address}, ${method}, ${changes}`; p.type("ann@example.com"); p.children.sink.location.href = blank;
    p.on.submit = event => { event.preventDefault(); for (const change of changes) p.form.method = change; showStep2(p); p.children.sink.location.href = address; }; p.enter();
    for (let i = 0; i < 4; i++) { p.inspect(); await pause(); }
    assert.deepEqual(p.sent(), sent, name); goOn(p); p.click(p.node({tag: "button", type: "button", textContent: "Help"})); await pause(); p.unload(); p.leave(); await pause();
    assert.deepEqual(p.sent(), sent, `${name}, over`); p.scope.__vaultInline.dispose();
  }));
});
for (const safari of [false, true]) test(`step 1 is recorded before the first request of step 2, wherever that appears (${safari ? "Safari" : "Chrome"})`, async () => {
  const other = {defaultView: {getComputedStyle: el => el.style}, elementFromPoint: () => null}, ann = ["ann@example.com"];
  // [form, frames, where the password is and whether the username stays, method, recorded]
  const cases = [];
  for (const method of ["post", undefined]) {
    cases.push([`into a blank frame, ${method}`, {form: {method, target: "sink"}, frames: [{name: "sink", blank: true}]}, {}, "hidden", method ? ann : []]);
    cases.push([`password in another frame, ${method}`, {form: {method}}, {ownerDocument: other}, "removed", ann]);
    cases.push([`password in another frame, username hidden, ${method}`, {form: {method}}, {ownerDocument: other}, "hidden", ann]);
    cases.push([`password in another frame, username stays, ${method}`, {form: {method}}, {ownerDocument: other}, "stays", []]);
    cases.push([`password that is still opening, ${method}`, {form: {method}}, {parentElement: {tagName: "DIV", style: {display: "block", visibility: "visible", opacity: "1", overflowX: "hidden", overflowY: "hidden"}, getBoundingClientRect: () => ({left: 0, top: 0, right: 400, bottom: 0}), querySelectorAll: () => [], parentElement: null}}, "removed", ann]);
  }
  await Promise.all(cases.flatMap(([name, options, where, username, sent]) => [false, true].map(async later => {
    const p = step1Page({...options, safari}); p.type("ann@example.com");
    const show = () => {
      if (username === "removed") p.input.isConnected = false; else if (username === "hidden") p.input.style = {...p.input.style, display: "none"};
      const password = p.field({type: "password", autocomplete: "current-password", ...where}); p.inputs.push(password);
      if (p.children.sink) p.children.sink.location.href = "https://example.com/done"; // After a redirect.
      p.scope.document.activeElement = password; p.dispatch("focusin", password);
    };
    p.on.submit = event => { event.preventDefault(); if (later) setTimeout(show, 0); else show(); }; p.enter();
    for (let i = 0; i < 4; i++) { await pause(); p.inspect(); }
    await pause(); assert.deepEqual(p.sent(), sent, `${name}, later=${later}`);
    const actions = p.requests.filter(r => r.action === "remember-step1-username" || r.action === "automatic-login" || (r.action === "open-inline" && r.field === "password")).map(r => r.action);
    assert.ok(actions.length > sent.length, `${name}: step 2 opens`); assert.equal(actions.indexOf("remember-step1-username"), sent.length ? 0 : -1, `${name}, later=${later}`);
    p.scope.__vaultInline.dispose();
  })));
});
test("a form that turns into a POST only after a script sent it by GET into a blank frame is not recorded", async () => {
  const frames = [{name: "sink", blank: true}];
  await Promise.all(["enter", "click"].flatMap(act => [showStep2, p => { p.input.isConnected = false; }].map(async show => {
    const p = step1Page({form: {method: undefined, target: "sink"}, frames}); p.type("ann@example.com");
    p.on.submit = event => { event.preventDefault(); setTimeout(() => { // The frame has loaded: 303 to /done.
      p.children.sink.location.href = "https://example.com/done"; p.form.method = "post"; show(p);
      const password = p.field({type: "password", autocomplete: "current-password"}); p.inputs.push(password); p.scope.document.activeElement = password; p.dispatch("focusin", password);
    }, 3); };
    p[act](); for (let i = 0; i < 4; i++) { await pause(); p.inspect(); }
    goOn(p); p.navigate("/account"); await pause(); p.expire(); p.unload(); p.leave(); await pause(); assert.deepEqual(p.sent(), []); p.scope.__vaultInline.dispose();
  })));
});
test("a button that a handler turns into a GET sends no POST into a blank frame", async () => {
  for (const [attrs, sent] of [[{formmethod: "get"}, []], [{formmethod: "bogus"}, []], [{formmethod: "post"}, ["ann@example.com"]], [{}, ["ann@example.com"]]]) for (const cancelled of [false, true]) {
    const p = step1Page({form: {target: "sink"}, frames: [{name: "sink", blank: true}], quiet: true}); p.type("ann@example.com");
    p.on.submit = event => { Object.assign(p.next.attrs, attrs); if (cancelled) { event.preventDefault(); showStep2(p); } }; p.enter();
    assert.deepEqual(await linger(p), sent, `${JSON.stringify(attrs)}, cancelled=${cancelled}`); p.scope.__vaultInline.dispose();
  }
});
test("a card field is no step 2: it opens its suggestions and records nothing", async () => {
  const card = {type: "text", autocomplete: "cc-number", name: "cardnumber"}, code = {type: "text", autocomplete: "cc-csc", name: "cvc"};
  const acts = {"prevented Enter": p => { p.on.keydown = event => event.preventDefault(); p.enter(); }, "no-op Enter": p => { p.next.type = "button"; p.enter(); }, "no-op press": p => { p.next.type = "button"; p.click(); }, "cancelled submit": p => { p.on.submit = event => event.preventDefault(); p.enter(); }};
  await Promise.all(Object.entries(acts).flatMap(([name, act]) => [[card], [card, code]].flatMap(extra => [false, true].map(async safari => {
    const p = step1Page({extra, safari}); p.type("ann@example.com"); act(p); await pause();
    const number = p.inputs[1]; p.scope.document.activeElement = number;
    p.dispatch("pointerdown", number); p.dispatch("focusin", number); p.dispatch("click", number, {detail: 1}); await pause(); p.inspect(); await pause();
    assert.deepEqual(p.sent(), [], name);
    // The fixture grants no picker, so the press and the focus can both ask for one.
    assert.equal(p.requests.some(r => r.action === "open-inline" && r.mode === "card"), !safari, `${name}: card suggestions`);
    p.dispatch("input", number); goOn(p); p.expire(); p.unload(); p.leave(); await pause(); assert.deepEqual(p.sent(), [], name); p.scope.__vaultInline.dispose();
  }))));
});
