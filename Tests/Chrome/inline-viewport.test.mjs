import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {otpOverlayFixture} from "./otp-overlay-fixture.mjs";
import {step1Page} from "./step1-fixture.mjs";
const source = await fs.readFile(new URL("../../ChromeExtension/inline.js", import.meta.url), "utf8");
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const policySource = await fs.readFile(new URL("../../ChromeExtension/form-policy.js", import.meta.url), "utf8");
const pause = () => new Promise(resolve => setTimeout(resolve, 8));

// Models the measured iOS WebKit behavior: with the keyboard open, fixed CSS
// top:195px produced client top:-60px (visualViewport.offsetTop was 255px).
function fixture({webkit = true, offsetX = 0, offsetY = 255, card = false, username = false, height = 397, top = 384, open, safari = false, values = {}, fieldHeight = 40, wrapper, automatic} = {}) {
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
  const scope = {...f.scope, ...(safari ? {__vaultSafariDocument: "public-document"} : {}), URL, TextEncoder, innerWidth: 393, innerHeight: 793, visualViewport: viewport,
    getComputedStyle: el => el === f.scope.document.documentElement ? {opacity: parentOpacity, visibility: "visible", filter: "none"} : el.style,
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getURL: p => `chrome-extension://test/${p}`,
      async sendMessage(message) { requests.push(message);
        if (message.action === "open-inline" && open) await open;
        if (message.action === "automatic-login" && automatic) return automatic;
        return message.action === "open-inline" ? {token: "public-token"} : {}; },
      onMessage: {addListener(fn) {receive = fn;}, removeListener() {}}}},
    MutationObserver: class {constructor(fn) {mutation = fn;} observe() {} disconnect() {}},
    addEventListener(name, fn) {windowEvents.set(name, fn);}, removeEventListener() {}, setTimeout, clearTimeout, setInterval, clearInterval};
  vm.createContext(scope); vm.runInContext([detectorSource, policySource, source].join("\n"), scope);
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

// Step-1 username capture (security-review/70).
const user = "Person@Example.com";
const typedPage = options => { const p = step1Page(options); p.type(` ${user} `); return p; };
const prevent = event => event.preventDefault();
const formless = {formless: true, button: {type: "button"}};
const transitions = {
  "a route change": p => { p.route("/challenge"); p.mutate(); },
  "a route change without a redraw": p => { p.route("/challenge"); p.entryChange(); },
  "a hidden username": p => { p.field.style.display = "none"; p.mutate(); },
  "a removed username": p => { p.field.isConnected = false; p.mutate(); },
  "a password field": p => { p.showPassword(); p.mutate(); },
  "a new-password field": p => { p.showPassword({autocomplete: "new-password"}); p.mutate(); },
  "a code field": p => { p.showPassword({type: "text", name: "code", autocomplete: "one-time-code"}); p.mutate(); },
  "the username field turned into the password": p => { Object.assign(p.field, {type: "password", autocomplete: "current-password", name: "password", value: ""}); p.mutate(); },
};
test("typing and submitting a same-origin POST form records the trimmed username once", () => {
  for (const options of [{}, {method: "POST"}, {target: "_self"},
    {method: null, action: "https://example.com/session?flow=abc&step=1", button: {attributes: {formmethod: "post"}}}]) {
    for (const submit of [p => p.click(), p => p.enter(), p => p.submit(p.next), ...(options.button ? [] : [p => p.submit()])]) {
      const p = typedPage(options); assert.deepEqual(p.recorded(), [], "typing alone records nothing");
      submit(p); p.flush(); assert.deepEqual(p.recorded(), [user], JSON.stringify(options));
      p.pagehide(); p.wait(20000); assert.equal(p.recorded().length, 1);
      assert.deepEqual(Object.keys(p.requests.find(r => r.action === "remember-step1-username")).sort(), ["action", "contentVersion", "time", "username"]);
    }
  }
});
for (const [name, move] of Object.entries(transitions)) test(`a script-handled submission is recorded at ${name}, not before`, () => {
  const ways = {
    "prevented submit by click": [{}, p => { p.page.submit.push(prevent); p.click(); }],
    "prevented submit by Enter": [{}, p => { p.page.submit.push(prevent); p.enter(); }],
    "Next button outside any form": [formless, p => p.click()],
    "Enter outside any form": [formless, p => p.enter()],
    "method-less form": [{method: null}, p => { p.page.submit.push(prevent); p.click(); }],
  };
  for (const [way, [options, submit]] of Object.entries(ways)) {
    const p = typedPage(options); submit(p); p.flush(); p.mutate(); p.wait(3000); p.mutate();
    assert.deepEqual(p.recorded(), [], way);
    move(p); assert.deepEqual(p.recorded(), [user], `${way}: without any delay`);
    p.mutate(); p.wait(20000); p.mutate(); assert.equal(p.recorded().length, 1);
    // The same transition already in the page's own handler, also when it cancels the event.
    const q = typedPage(options); q.page.click.push(event => { event.preventDefault(); move(q); });
    q.click(); q.flush(); assert.deepEqual(q.recorded(), [user], `${way}: in the click handler`);
  }
});
test("a field the page changed and removed in one turn records nothing; an unchanged one records once", () => {
  for (const [value, expected] of [["other@example.com", []], [user.toLowerCase(), []], [null, [user]]]) {
    for (const [options, name, act] of [[{}, "submit", p => p.click()], [{}, "submit", p => p.enter()], [formless, "click", p => p.click()], [formless, "keydown", p => p.enter()]]) {
      for (const later of [false, true]) {
        const p = typedPage(options), leave = () => { if (value) p.field.value = value; p.field.isConnected = p.form.isConnected = false; p.showPassword(); };
        p.page[name].push(event => { if (name === "submit" || !later) event.preventDefault(); if (!later) leave(); });
        act(p); p.flush(); if (later) { leave(); p.mutate(); }
        p.mutate(); p.wait(1000); p.mutate(); p.pagehide();
        assert.deepEqual(p.recorded(), expected, `${name} ${value} ${later ? "later" : "in the handler"}`);
      }
    }
  }
});
test("the recorded time is that of the submission, not of the later transition", () => {
  const p = typedPage(formless), submitted = p.now(); p.click(); p.flush(); p.wait(7000); p.showPassword(); p.mutate();
  assert.equal(p.requests.find(r => r.action === "remember-step1-username").time, submitted);
});
test("the username can stay visible over a route change; a later choice does not undo it", () => {
  const p = typedPage(); p.page.submit.push(prevent); p.click(); p.flush();
  p.route("/options"); p.entryChange(); assert.deepEqual(p.recorded(), [user]);
  const use = p.add("BUTTON", {type: "button", textContent: "Use a password"});
  p.wait(60000); p.click(use); p.flush(); p.showPassword(); p.mutate();
  assert.deepEqual(p.recorded(), [user]);
});
test("the username is sent before the step-2 picker opens", async () => {
  const p = typedPage(formless); p.click(); p.flush();
  const password = p.showPassword(); p.document.activeElement = password;
  p.mutate(); p.wait(200); await pause();
  const actions = p.requests.map(r => r.action);
  assert.ok(actions.indexOf("remember-step1-username") >= 0);
  assert.ok(actions.indexOf("remember-step1-username") < actions.indexOf("automatic-login"));
});
test("a page-initiated same-origin navigation records at pagehide; Back, Reload, typed addresses and other origins do not", () => {
  const go = (values, prepare = () => {}, options = formless) => {
    const p = typedPage(options); prepare(p); p.click(); p.flush(); if (values) p.navigate(values); assert.deepEqual(p.recorded(), []); p.pagehide(); return p.recorded();
  };
  assert.deepEqual(go({destination: {url: "https://example.com/password"}}), [user]);
  assert.deepEqual(go({navigationType: "replace", destination: {url: "https://example.com/password"}}, p => p.page.submit.push(prevent), {}), [user]);
  assert.deepEqual(go(null), [], "an address typed in the browser");
  assert.deepEqual(go({isTrusted: false}), []);
  for (const navigationType of ["reload", "traverse"]) assert.deepEqual(go({navigationType}), []);
  assert.deepEqual(go({destination: {url: "https://sso.example.net/start"}}), []);
  // Back inside a single-page app changes the route too.
  const p = typedPage(formless); p.click(); p.flush(); p.navigate({navigationType: "traverse", destination: {sameDocument: true}});
  p.route("/"); p.entryChange(); assert.deepEqual(p.recorded(), []);
});
test("a native submission that is not a same-origin HTTPS POST in this tab never records", () => {
  const set = (key, value) => p => { p.form[key] = value; }, method = value => p => { p.form.attributes.method = value; };
  const cases = {
    "explicit GET": [{method: "get"}], "explicit GET, prevented": [{method: "GET"}, prevent], "omitted method": [{method: null}], "invalid method": [{method: "put"}],
    "dialog": [{method: "dialog"}], "formmethod GET": [{button: {attributes: {formmethod: "get"}}}],
    "empty formmethod": [{button: {attributes: {formmethod: ""}}}], "other origin": [{action: "https://sso.example.net/start"}],
    "HTTP action": [{action: "http://example.com/session"}], "new tab": [{target: "_blank"}], "a frame": [{target: "sink"}],
    "formtarget": [{button: {attributes: {formtarget: "_blank"}}}],
    "handler changes the method": [{}, null, method("get")], "handler removes the method": [{}, null, p => { delete p.form.attributes.method; }],
    "handler changes the action": [{}, null, set("action", "https://attacker.invalid/")],
    "handler replaces the value": [{}, null, p => { p.field.value = "other@example.com"; }],
    "handler removes the form": [{}, null, p => { p.form.isConnected = p.field.isConnected = false; }],
    "handler hides the username, then GET": [{method: null}, null, p => { p.field.style.display = "none"; }],
  };
  for (const [name, [options, handler, change]] of Object.entries(cases)) for (const submit of [p => p.click(), p => p.enter()]) {
    const p = typedPage(options);
    if (handler) p.page.submit.push(handler);
    if (change) p.page.submit.push(() => change(p));
    submit(p); p.navigate({destination: {url: "https://example.com/session?identifier=x"}}); p.flush(); p.mutate();
    if (!handler) { p.route("/session"); p.mutate(); p.showPassword(); p.mutate(); }
    p.pagehide(); assert.deepEqual(p.recorded(), [], name);
  }
  // The same GET when the click's own handler already moved the page.
  const p = typedPage({method: null}); p.page.click.push(() => { p.field.style.display = "none"; });
  p.click(); p.flush(); p.mutate(); p.pagehide(); assert.deepEqual(p.recorded(), []);
});
test("only the user's own text counts", () => {
  const attempts = {
    "script value, no event": p => { p.field.value = "script@example.com"; },
    "script value after typing": p => { p.type(user); p.field.value = "script@example.com"; },
    "untrusted input event": p => { p.type(user); p.type(user, false); },
    "cleared by the user": p => { p.type(user); p.type(""); },
    "text of another field": p => { p.type(user, true, p.add("INPUT", {type: "text", name: "comment"})); p.field.value = user; },
    "filled by Vault with the same text": p => { p.type(user); p.scope.__vaultInline.filledByVault(p.field); },
    "invalid value": p => { p.type("person"); p.field.valid = false; },
    "blank": p => p.type("   "),
    "257 bytes": p => p.type("a".repeat(257)), "258 bytes": p => p.type("é".repeat(129)),
  };
  for (const [name, prepare] of Object.entries(attempts)) {
    const p = step1Page(); prepare(p); p.click(); p.flush(); p.route("/next"); p.mutate(); p.pagehide();
    assert.deepEqual(p.recorded(), [], name);
  }
  for (const value of ["a".repeat(256), "é".repeat(128)]) { const p = step1Page(); p.type(value); p.click(); p.flush(); assert.deepEqual(p.recorded(), [value]); }
});
test("a page with a visible secret field, a second username or another form's submit is no step 1", () => {
  const pages = {
    password: p => p.showPassword(), "new password": p => p.showPassword({autocomplete: "new-password"}),
    code: p => p.showPassword({type: "text", autocomplete: "one-time-code", name: "code"}),
    "second username": p => p.add("INPUT", {type: "email", name: "email", value: "other@example.com"}),
    "read-only username": p => { p.field.readOnly = true; }, "hidden username": p => { p.field.box = []; },
  };
  for (const [name, prepare] of Object.entries(pages)) {
    const p = typedPage(); prepare(p); p.click(); p.flush(); p.route("/next"); p.mutate(); assert.deepEqual(p.recorded(), [], name);
  }
  // A secret field Vault would not fill now is still on screen; a hidden helper is not.
  const secrets = {password: {}, "new-password": {autocomplete: "new-password"}, code: {type: "text", autocomplete: "one-time-code", name: "code"}};
  for (const [name, values] of Object.entries(secrets)) for (const state of ["readOnly", "disabled"]) {
    for (const act of [p => p.click(), p => p.enter()]) {
      const shown = typedPage(); shown.showPassword({...values, [state]: true}); act(shown); shown.flush(); shown.route("/next"); shown.mutate(); shown.pagehide();
      assert.deepEqual(shown.recorded(), [], `${name} ${state}`);
      for (const hidden of [{box: []}, {attributes: {"aria-hidden": "true"}}, {style: {display: "none", visibility: "visible", opacity: "1"}}]) {
        const p = typedPage(), helper = p.showPassword({...values, [state]: true, ...hidden}); act(p); p.flush(); assert.deepEqual(p.recorded(), [user], `hidden ${name} ${state}`);
        assert.equal(p.scope.__vaultDetectFields().inputs.includes(helper), false);
      }
    }
    // Filling still ignores these fields.
    const p = typedPage(), field = p.showPassword({...values, [state]: true}), found = p.scope.__vaultDetectFields();
    for (const key of ["inputs", "passwords", "codeFields", "codeTargets"]) assert.equal(found[key].includes(field), false, `${key} ${name} ${state}`);
  }
  const p = typedPage(), other = new p.Element("FORM", {action: "https://example.com/search", attributes: {method: "post"}});
  p.listeners.submit({isTrusted: true, target: other, submitter: null, defaultPrevented: false}); p.flush(); p.route("/search"); p.mutate();
  assert.deepEqual(p.recorded(), []);
  // Hidden password helpers and an empty second username do not matter.
  const q = typedPage(); q.showPassword({attributes: {"aria-hidden": "true"}}); q.add("INPUT", {type: "email", name: "newsletter_email"});
  q.click(); q.flush(); assert.deepEqual(q.recorded(), [user]);
});
test("untrusted events, plain typing and gestures that submit nothing never record", () => {
  const p = typedPage(formless);
  p.click(p.next, {isTrusted: false}); p.enter({isTrusted: false}); p.flush(); p.route("/next"); p.mutate(); p.navigate({destination: {url: "https://example.com/x"}}); p.pagehide();
  assert.deepEqual(p.recorded(), []);
  const q = typedPage(); q.submit(null, false); q.flush(); q.route("/next"); q.mutate(); q.pagehide(); assert.deepEqual(q.recorded(), []);
  for (const values of [{isComposing: true}, {shiftKey: true}, {ctrlKey: true}, {metaKey: true}, {altKey: true}, {key: "a"}]) {
    const r = typedPage(formless); r.enter(values); r.flush(); r.route("/next"); r.mutate(); assert.deepEqual(r.recorded(), [], JSON.stringify(values));
  }
  // Cancelled by the page before anything moved: a click, Enter, and the implicit click of Enter.
  for (const [cancel, act] of [["click", r => r.click()], ["keydown", r => r.enter()], ["click", r => r.enter()]]) {
    const r = typedPage(); r.page[cancel].push(prevent); act(r); r.flush(); r.route("/later"); r.mutate(); r.pagehide();
    assert.deepEqual(r.recorded(), [], cancel);
  }
});
test("only a visible, enabled submit or Next button of this step arms it", () => {
  const press = (values, options = formless) => { const p = typedPage(options), el = p.add("BUTTON", {type: "button", ...values}); p.click(el); p.flush(); p.showPassword(); p.mutate(); return p.recorded(); };
  assert.deepEqual(press({textContent: "Continue"}), [user]);
  assert.deepEqual(press({tagName: "DIV", attributes: {role: "button"}, textContent: "Next"}), [user]);
  for (const values of [{textContent: "Forgot email?"}, {textContent: "Create account"}, {textContent: "Continue with SSO"}, {textContent: "Help"}, {textContent: "Next", box: []},
    {textContent: "Next", attributes: {"aria-hidden": "true"}}, {textContent: "Next", attributes: {"aria-disabled": "true"}}, {textContent: "Next", disabled: true},
    {tagName: "A", attributes: {href: "https://example.com/help"}, textContent: "Next"}]) assert.deepEqual(press(values), [], JSON.stringify(values));
  assert.deepEqual(press({textContent: "Next"}, {}), [], "outside a form that has its own submit button");
});
test("a pending step ends after ten seconds, further typing, a script change or an unrelated control", () => {
  const ends = {
    "ten seconds": p => p.wait(10000), "further typing": p => p.type("other@example.com"), "retyping the same text": p => p.type(p.field.value),
    "script value": p => { p.field.value = "script@example.com"; p.mutate(); }, "script value with the move": p => { p.field.value = "script@example.com"; },
    "script clears it": p => { p.field.value = ""; p.mutate(); }, "untrusted input": p => p.type(p.field.value, false),
    "Vault's pick": p => p.scope.__vaultInline.filledByVault(p.field), "a link": p => { p.click(p.add("A", {textContent: "Help"})); p.flush(); },
    "a checkbox": p => { p.click(p.add("INPUT", {type: "checkbox"})); p.flush(); }, "dispose": p => p.dispose(),
  };
  for (const [name, end] of Object.entries(ends)) {
    const p = typedPage(formless); p.click(); p.flush(); end(p); p.route("/next"); p.mutate(); assert.deepEqual(p.recorded(), [], name);
  }
  const p = typedPage(formless); p.click(); p.flush(); p.wait(9999);
  p.click(p.field); p.flush(); p.route("/next"); p.mutate(); assert.deepEqual(p.recorded(), [user], "a click in the field itself changes nothing");
});
test("a submit inside an open shadow root is judged like any other", () => {
  const p = typedPage({shadow: true}); p.click(); p.flush(); assert.deepEqual(p.recorded(), [user]);
  const q = typedPage({shadow: true, method: null}); q.click(); q.flush(); q.navigate({destination: {url: "https://example.com/session?identifier=x"}}); q.pagehide();
  assert.deepEqual(q.recorded(), []);
  assert.ok(q.root.listeners.submit); q.dispose(); assert.equal(q.root.listeners.submit, undefined);
});
test("typed text does not outlive the page view, and dispose removes every capture listener", () => {
  const p = typedPage(); p.pagehide(); p.click(); p.flush(); assert.deepEqual(p.recorded(), [], "restored from the back-forward cache");
  p.dispose(); for (const name of ["input", "submit", "click", "keydown"]) assert.equal(p.listeners[name], undefined);
});

// The page turns the focused username field into the next step's field, on the same URL.
const nextStep = {password: {type: "password", autocomplete: "current-password", name: "password", value: ""},
  code: {type: "text", autocomplete: "one-time-code", name: "code", maxLength: 6, value: ""}};
async function openUsernamePicker(safari = false) {
  const f = fixture({username: true, webkit: false, offsetY: 0, height: 900, top: 100, safari, values: {form: null, checkValidity: () => true}}); await pause();
  const at = values => ({isTrusted: true, defaultPrevented: false, composedPath: () => [f.input], ...values});
  f.input.value = "person"; f.windowEvents.get("input")(at()); f.listeners.get("input")(at()); await settle();
  assert.deepEqual(f.typed().at(-1), ["filter-inline", "public-token", "person"]); f.requests.length = 0;
  return {...f, enter() { const event = at({key: "Enter"}); f.windowEvents.get("keydown")(event); f.listeners.get("keydown")(event); },
    become(values) { Object.assign(f.input, values); f.mutate(); }};
}
for (const safari of [false, true]) for (const when of ["in the handler", "later"]) {
  test(`an open username picker becomes the password picker when its field does (${safari ? "Safari" : "Chrome"}, ${when})`, async () => {
    const f = await openUsernamePicker(safari); f.enter();
    if (when === "later") await pause();
    f.become(nextStep.password);
    assert.equal(f.requests.find(r => r.action === "invalidate-inline").token, "public-token", "the old rows are withdrawn at once");
    await settle(); await settle();
    const actions = f.requests.map(r => r.action), open = f.requests.filter(r => r.action === "open-inline");
    assert.equal(f.requests.filter(r => r.action === "remember-step1-username").map(r => r.username).join(), "person");
    assert.equal(open.length, 1); assert.deepEqual([open[0].mode, open[0].field, open[0].replaces, "query" in open[0]], ["login", "password", "public-token", false]);
    assert.ok(actions.indexOf("remember-step1-username") < actions.indexOf("open-inline")); assert.equal(actions.includes("filter-inline"), false);
    assert.equal(f.frames.length, 2); assert.equal(f.hosts[0].removed, true); assert.equal(f.hosts[1].removed, undefined);
    assert.equal(f.scope.document.activeElement, f.input); assert.equal(f.verify(), true);
    f.mutate(); await settle(); assert.equal(f.frames.length, 2, "it stays open");
    f.scope.__vaultInline.dispose();
  });
}
test("a username picker follows its field to a code, and closes when there is nothing to pick for", async () => {
  const f = await openUsernamePicker(); f.enter(); await pause(); f.become(nextStep.code); await settle();
  assert.deepEqual(f.requests.filter(r => r.action === "open-inline").map(r => r.mode), ["code"]); f.scope.__vaultInline.dispose();
  for (const values of [{...nextStep.password, value: "already-filled"}, {type: "text", autocomplete: "", name: "comment"}, {isConnected: false, getClientRects: () => []}]) {
    const g = await openUsernamePicker(); g.become(values); await settle();
    assert.equal(g.hosts[0].removed, true); assert.equal(g.requests.some(r => r.action === "open-inline"), false); g.scope.__vaultInline.dispose();
  }
  // A field that is only disabled while the page works keeps its picker.
  const h = await openUsernamePicker(); h.become({disabled: true}); assert.equal(h.requests.length, 0); h.scope.__vaultInline.dispose();
});

test("a refused automatic password asks once and opens the password picker without a message", async () => {
  for (const safari of [false, true]) {
    const f = fixture({automatic: {filled: false}, safari}); await pause(); f.mutate(); await new Promise(resolve => setTimeout(resolve, 200));
    const sent = f.requests.filter(r => ["automatic-login", "open-inline"].includes(r.action));
    assert.deepEqual(sent.map(r => r.action), ["automatic-login", "open-inline"]);
    assert.equal(sent[1].field, "password"); assert.equal("feedback" in sent[1], false); assert.equal(f.hosts.at(-1).isConnected, true);
    f.scope.__vaultInline.dispose();
  }
  const f = fixture({automatic: {filled: true}}); await pause();
  assert.equal(f.requests.some(r => r.action === "open-inline"), false); f.scope.__vaultInline.dispose();
});
