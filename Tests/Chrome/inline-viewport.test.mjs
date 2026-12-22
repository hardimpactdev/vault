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
function fixture({webkit = true, offsetX = 0, offsetY = 255, card = false} = {}) {
  const f = otpOverlayFixture(), requests = [], events = new Map(), windowEvents = new Map();
  let receive, mutation, covered = false, parentOpacity = "1";
  const viewport = {offsetLeft: offsetX, offsetTop: offsetY, width: 393, height: 397,
    addEventListener(name, fn) { events.set(name, fn); }, removeEventListener() {}};
  const shift = () => ({x: webkit ? -viewport.offsetLeft : 0, y: webkit ? -viewport.offsetTop : 0});
  const rect = (left, top, width, height) => ({left, top, x: left, y: top, width, height, right: left + width, bottom: top + height});
  const input = f.overlay;
  input.focus = () => {f.scope.document.activeElement = input;};
  Object.assign(input, card ? {tagName: "INPUT", type: "text", autocomplete: "cc-number", name: "cardnumber", style: {display: "block", visibility: "visible", opacity: "1"}}
    : {type: "password", autocomplete: "current-password", name: "password", style: {display: "block", visibility: "visible", opacity: "1"}});
  input.getBoundingClientRect = () => rect(24 + shift().x, 384 + shift().y, 300, 40);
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
  const scope = {...f.scope, URL, innerWidth: 393, innerHeight: 793, visualViewport: viewport,
    getComputedStyle: el => el === f.scope.document.documentElement ? {opacity: parentOpacity, visibility: "visible", filter: "none"} : el.style,
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getURL: p => `chrome-extension://test/${p}`,
      async sendMessage(message) { requests.push(message); return message.action === "open-inline" ? {token: "public-token"} : {}; },
      onMessage: {addListener(fn) {receive = fn;}, removeListener() {}}}},
    MutationObserver: class {constructor(fn) {mutation = fn;} observe() {} disconnect() {}},
    addEventListener(name, fn) {windowEvents.set(name, fn);}, removeEventListener() {}, setTimeout, clearTimeout, setInterval, clearInterval};
  vm.createContext(scope); vm.runInContext(detectorSource + "\n" + source, scope);
  return {...f, scope, requests, viewport, events, windowEvents, topLayer, rect, mutate: () => mutation(),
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
