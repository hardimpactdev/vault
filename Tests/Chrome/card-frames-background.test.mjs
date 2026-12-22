import test from "node:test";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";

// Worker side of card fill in payment provider frames (security-review/64).
// Public synthetic values only. Tab 7: top document on shop.example (frame 0),
// a wrapper frame (1, wrap.example) holding provider frames 2 and 3 (pay.example),
// a top-level provider frame 4 (pay.example) and a hostile frame 5 (evil.example).
const pause = (ms = 15) => new Promise(resolve => setTimeout(resolve, ms));
globalThis.crypto ??= (await import("node:crypto")).webcrypto;
const listeners = [], connectors = [];
const card = "00000000-0000-0000-0000-000000000106";
const credential = {mode: "card", number: "4111111111111111", expMonth: "09", expYear: "2028", securityCode: "123", cardholderName: "Public Fixture"};
let state;
function reset(extra = {}) {
  state = {tabMessages: [], scripts: [], native: [], roles: {"doc-2": ["cc-number"], "doc-3": ["cc-exp", "cc-csc"], "doc-4": [], "doc-5": ["cc-number", "cc-exp", "cc-csc"]},
    topRoles: ["cc-name"], shown: true, focus: null, ...extra};
}
reset();
const frames = {
  0: {documentId: "top-doc", origin: "https://shop.example", url: "https://shop.example/checkout"},
  1: {documentId: "doc-1", origin: "https://wrap.example", url: "https://wrap.example/wrapper", parent: 0, offset: {left: 100, top: 200, scale: 1}},
  2: {documentId: "doc-2", origin: "https://pay.example", url: "https://pay.example/field?number", parent: 1, offset: {left: 10, top: 20, scale: 1}},
  3: {documentId: "doc-3", origin: "https://pay.example", url: "https://pay.example/field?expiry", parent: 1, offset: {left: 10, top: 80, scale: 1}},
  4: {documentId: "doc-4", origin: "https://pay.example", url: "https://pay.example/controller", parent: 0, offset: {left: 0, top: 500, scale: 1}},
  5: {documentId: "doc-5", origin: "https://evil.example", url: "https://evil.example/fields", parent: 0, offset: {left: 500, top: 0, scale: 1}}
};
const byDocument = id => Object.entries(frames).find(([, f]) => f.documentId === id);
// A sandbox can have an HTTPS address but an opaque security origin. Execute
// the worker probe with both values so switching back to location.origin fails.
function probe(func, id, f) {
  const self = {origin: f.origin, name: `frame-${id}`};
  self.top = id === "0" ? self : {};
  const location = new URL(f.url);
  location.ancestorOrigins = {length: f.parent === 0 ? 1 : id === "0" ? 0 : 2};
  return runInNewContext(`(${func})()`, {self, window: self, location});
}
const tab = {id: 7, windowId: 2, active: true, url: frames[0].url};
const event = () => ({addListener() {}, removeListener() {}});
globalThis.chrome = {
  runtime: {onInstalled: event(), onMessage: {addListener(fn) { listeners.push(fn); }}, onConnect: {addListener(fn) { connectors.push(fn); }},
    getURL: p => `chrome-extension://test/${p}`,
    connectNative() {
      let callback;
      return {onMessage: {addListener(fn) { callback = fn; }}, onDisconnect: {addListener() {}}, disconnect() {},
        postMessage(request) {
          state.native.push(request);
          queueMicrotask(() => callback(request.mode === "list-card"
            ? {id: request.id, status: "suggestions", suggestions: [{id: card, name: "Public test card", username: "Visa · •••• 1111 · 09/28"}]}
            : {id: request.id, status: "ok", itemID: card, credential}));
        }};
    }},
  action: {onClicked: event(), setBadgeText() {}, setTitle() {}, setPopup() {}},
  contextMenus: {removeAll(fn) { fn(); }, create() {}, onClicked: event()}, commands: {onCommand: event()},
  permissions: {onAdded: event(), onRemoved: event(), async contains() { return true; }},
  storage: undefined,
  tabs: {async query() { return [tab]; }, onRemoved: event(), onUpdated: event(), onActivated: event(),
    async get() { return {...tab}; },
    async sendMessage(tabId, message, options) {
      state.tabMessages.push({message, options});
      if (message.action === "open-frame-inline") return {shown: state.shown};
      if (message.action === "verify-inline") return {visible: true};
      return undefined;
    }},
  scripting: {async getRegisteredContentScripts() { return []; }, async registerContentScripts() {}, async unregisterContentScripts() {},
    async executeScript(options) {
      if (options.files) return [];
      const {target} = options;
      if (options.func?.name === "focusPath") {
        // The focused frame and its ancestors hold the focus; each ancestor's activeElement is the child frame.
        const chain = [];
        for (let id = state.focus; Number.isInteger(id); id = frames[id].parent) chain.push(id);
        return Object.entries(frames).map(([key, f]) => {
          const id = Number(key), at = chain.indexOf(id), child = at > 0 ? chain[at - 1] : undefined;
          let depth = 0; for (let up = f.parent; Number.isInteger(up); up = frames[up].parent) depth++;
          return {frameId: id, documentId: f.documentId, result: {focused: at >= 0, depth, frame: child !== undefined,
            ...(child !== undefined ? frames[child].offset : {})}};
        });
      }
      if (target.allFrames) return Object.entries(frames).map(([id, f]) => ({frameId: Number(id), documentId: f.documentId,
        result: probe(options.func, id, f)}));
      if (target.frameIds?.[0] === 0) return [{frameId: 0, documentId: "top-doc", result: tab.url}];
      const [documentId] = target.documentIds;
      const [id, f] = byDocument(documentId);
      if (options.func?.name !== "pageFields") {
        // liveDocument (top) and liveFrame (a frame): answer as the real functions would.
        return [{documentId, result: id === "0" ? true : probe(options.func, id, f)}];
      }
      const [operation, , value] = options.args;
      state.scripts.push({documentId, operation, credential: value ?? null});
      if (operation === "inspect-card-frame") return [{documentId, result: {mode: "card", roles: state.roles[documentId]}}];
      if (operation === "inspect-card-top") return [{documentId, result: {mode: "card", roles: state.topRoles, ...(state.section ? {frames: state.section} : {})}}];
      if (operation === "card-frame") return [{documentId, result: {filled: true, roles: state.roles[documentId]}}];
      if (operation === "card-top") return [{documentId, result: {filled: true, roles: state.topRoles}}];
      return [{documentId, result: {error: "unexpected"}}];
    }}
};
await import("../../ChromeExtension/background.js");
await pause();
// A frame that reports a gesture holds the focus, unless the test moves it.
function send(message, frameId, focus = message.action === "frame-card" ? frameId : state.focus) {
  state.focus = focus;
  const f = frames[frameId];
  const sender = {tab: {id: 7}, frameId, documentId: f.documentId, origin: f.origin, url: f.url};
  return new Promise(resolve => {
    let answered = false;
    for (const fn of listeners) if (fn(message, sender, value => { answered = true; resolve(value); }) === true) return;
    if (!answered) resolve(undefined);
  });
}
const box = {left: 4, top: 6, width: 300, height: 40};
const opened = () => state.tabMessages.filter(m => m.message.action === "open-frame-inline");
async function pick() {
  const {token} = opened().at(-1).message;
  let messageHandler;
  const posted = [];
  const port = {name: `vault-inline:${token}`, sender: {tab: {id: 7}, frameId: 9, documentId: "picker",
    origin: "chrome-extension://test", url: `chrome-extension://test/picker.html#${token}`},
    onDisconnect: {addListener() {}}, onMessage: {addListener(fn) { messageHandler = fn; }},
    postMessage(value) { posted.push(value); }, disconnect() {}};
  for (const fn of connectors) fn(port);
  messageHandler({action: "load"}); await pause(40);
  messageHandler({action: "select", itemID: card}); await pause(60);
  return posted;
}


test("a press in a nested provider frame opens the picker in the top document at the summed position", async () => {
  reset();
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  const [open] = opened();
  assert.deepEqual(open.options, {documentId: "top-doc"});
  // Box inside frame 2 plus frame 2's place inside frame 1; the top adds frame 1 (its focused frame element) live.
  assert.deepEqual(open.message.box, {left: 14, top: 26, width: 300, height: 40});
});

test("no picker unless the reporting frame holds the focus on a single path from the top", async () => {
  reset();
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2, 3);
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2, null);
  assert.equal(opened().length, 0);
});

test("a focus without a Tab report never opens card suggestions (script focus through a provider API)", async () => {
  reset();
  await send({action: "frame-card", kind: "focus", role: "cc-number", box}, 2);
  assert.equal(opened().length, 0);
});

test("a focus counts only with a trusted Tab after which the focus was in that same frame", async () => {
  reset();
  // Tab from the top into the wrapper; the focus lands in frame 2.
  await send({action: "frame-tab", into: true}, 0, 2);
  await send({action: "frame-card", kind: "focus", role: "cc-number", box}, 2);
  assert.equal(opened().length, 1);
  // The report is used once.
  await send({action: "frame-card", kind: "focus", role: "cc-exp", box}, 3);
  assert.equal(opened().length, 1);
  // Tab out of the number frame (same origin) into the expiry frame.
  await send({action: "frame-tab", into: false}, 2, 3);
  await send({action: "frame-card", kind: "focus", role: "cc-exp", box}, 3);
  assert.equal(opened().length, 2);
  // A Tab that left a frame of another origin does not count.
  await send({action: "frame-tab", into: false}, 5, 3);
  await send({action: "frame-card", kind: "focus", role: "cc-exp", box}, 3);
  // A Tab into another frame (the hostile one), then a script focus into frame 3, does not count.
  await send({action: "frame-tab", into: true}, 0, 5);
  await send({action: "frame-card", kind: "focus", role: "cc-exp", box}, 3);
  assert.equal(opened().length, 2);
  // The Tab report may arrive just after the focus (it is sent after the key event).
  state.focus = 3;
  const pending = send({action: "frame-card", kind: "focus", role: "cc-exp", box}, 3);
  await pause(60); await send({action: "frame-tab", into: true}, 0, 3); await pending;
  assert.equal(opened().length, 3);
});

test("a pick discloses the provider and sends no card data to the merchant or another origin", async () => {
  reset();
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  const posted = await pick();
  const fills = state.scripts.filter(s => ["card-frame", "card-top"].includes(s.operation));
  assert.deepEqual(fills.map(s => [s.operation, s.documentId]), [["card-frame", "doc-2"], ["card-frame", "doc-3"]]);
  assert.equal(posted.find(m => m.status === "suggestions").recipient, "pay.example");
  assert.ok(fills.every(s => s.credential === credential));
  // The hostile frame and the wrapper frame never receive a card script or an inspection.
  assert.ok(!state.scripts.some(s => ["doc-5", "doc-1"].includes(s.documentId)));
  assert.equal(state.native.at(-1).mode, "select");
  assert.ok(!posted.some(m => m.status === "error"), JSON.stringify(posted));
});

test("the top receives fields only when it has the selected origin, including the port", async () => {
  const top = frames[0];
  try {
    for (const origin of ["https://pay.example:8443", "https://pay.example"]) {
      frames[0] = {...top, origin, url: origin + "/checkout"}; tab.url = frames[0].url;
      reset({topRoles: ["cc-name", "cc-csc", "cc-exp"], roles: {"doc-2": ["cc-number"]}});
      await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
      const posted = await pick();
      assert.equal(posted.find(m => m.status === "suggestions").recipient, "pay.example");
      const receivers = state.scripts.filter(s => s.credential).map(s => s.documentId);
      assert.deepEqual(receivers, origin === frames[2].origin ? ["doc-2", "top-doc"] : ["doc-2"]);
    }
  } finally { frames[0] = top; tab.url = top.url; }
});

test("a merchant number cannot complete a provider form that only has a security code", async () => {
  reset({topRoles: ["cc-number"], roles: {"doc-2": ["cc-csc"]}});
  await send({action: "frame-card", kind: "press", role: "cc-csc", box}, 2);
  const posted = await pick();
  assert.ok(!state.scripts.some(s => s.credential));
  assert.match(posted.at(-1).message, /No card number/);
});

test("the selected port is disclosed and opaque or mismatched siblings receive nothing", async () => {
  const selected = frames[2], sibling = frames[3];
  const origin = "https://pay.example:8443";
  try {
    frames[2] = {...selected, origin, url: origin + "/number"};
    for (const [actual, url] of [["null", origin + "/expiry"], [origin, sibling.url], [sibling.origin, sibling.url]]) {
      frames[3] = {...sibling, origin: actual, url};
      reset();
      await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
      const posted = await pick();
      assert.equal(posted.find(m => m.status === "suggestions").recipient, "pay.example:8443");
      assert.deepEqual(state.scripts.filter(s => s.credential).map(s => s.documentId), ["doc-2"]);
    }
  } finally { frames[2] = selected; frames[3] = sibling; }
});

test("two card numbers across the provider frames refuse the fill", async () => {
  // A second card form of the same provider elsewhere on the page, when the top names no section, refuses.
  reset({roles: {"doc-2": ["cc-number"], "doc-3": ["cc-exp", "cc-csc"], "doc-4": ["cc-number"], "doc-5": []}});
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  const posted = await pick();
  assert.ok(!state.scripts.some(s => s.operation === "card-frame"));
  assert.match(posted.at(-1).message, /more than one card form/);
});

test("a frame without a card field, a bad box, the top frame or a top that refuses to draw opens nothing lasting", async () => {
  reset({roles: {"doc-2": []}});
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  assert.equal(opened().length, 0);
  reset();
  await send({action: "frame-card", kind: "press", role: "cc-number", box: {left: 0, top: 0, width: 0, height: 0}}, 2);
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 0);
  assert.equal(opened().length, 0);
  reset({shown: false});
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  assert.equal(opened().length, 1);
  assert.ok(state.tabMessages.some(m => m.message.action === "dismiss-inline"));
});

test("with a top section, a same-origin frame of another card form on the page stays out", async () => {
  // The section around the anchored frame holds only the wrapper (frame 1); frame 4 is a direct child elsewhere.
  reset({roles: {"doc-2": ["cc-number"], "doc-3": ["cc-exp", "cc-csc"], "doc-4": ["cc-number"], "doc-5": []},
    section: [{name: "frame-1", src: frames[1].url}]});
  await send({action: "frame-card", kind: "press", role: "cc-number", box}, 2);
  const posted = await pick();
  assert.deepEqual(state.scripts.filter(s => s.operation === "card-frame").map(s => s.documentId), ["doc-2", "doc-3"]);
  assert.ok(!state.scripts.some(s => s.documentId === "doc-4"));
  assert.ok(!posted.some(m => m.status === "error"), JSON.stringify(posted));
});

// Escape in the frame closes the last session, so its two-minute expiry timer does not hold the run open.
test.after(() => send({action: "frame-close"}, 2));
