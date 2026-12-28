import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {otpOverlayFixture} from "./otp-overlay-fixture.mjs";
const source = await fs.readFile(new URL("../../ChromeExtension/inline.js", import.meta.url), "utf8");
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const pause = () => new Promise(resolve => setTimeout(resolve, 8));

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
