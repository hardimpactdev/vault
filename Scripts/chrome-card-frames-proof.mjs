#!/usr/bin/env node
// Real-Chrome proof for security-review/64 (VM only, public fixtures only): card fields in
// payment provider frames. Drives Google Chrome over the DevTools pipe with trusted mouse and
// key events, serves Tests/Chrome/Fixtures over local HTTPS under four host names (four
// origins), and checks for each layout and hosted field: the picker opens on a press and on a
// Tab, never on a script focus, and lines up with the field; one pick fills every card field
// in the right format; the hostile frame and an overlay attack get nothing; logins still work.
//
//   node Scripts/chrome-card-frames-proof.mjs <ChromeExtension dir> <output dir> <Debug Vault.app>
//
// The Debug Vault.app must already run with VAULT_UI_DEMO=1 VAULT_BRIDGE_DEMO=1 (public
// fixture vault: a GitHub login and the public Visa test card 4111 1111 1111 1111, 09/2028,
// CVC 123, holder "Public Fixture"). The extension copy is granted https://*/* at install.
// PROOF_ONLY=split,nested,... runs some variants; PROOF_PUBLIC=<url> also opens a public page.
import {spawn, execFileSync} from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import crypto from "node:crypto";
import os from "node:os";

const [extensionSource, outDir, vaultApp] = process.argv.slice(2).map(p => path.resolve(p));
const fixtures = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../Tests/Chrome/Fixtures");
fs.mkdirSync(outDir, {recursive: true});
const work = fs.mkdtempSync(path.join(os.tmpdir(), "vault-frames-proof-"));
const log = (...args) => { const line = args.join(" "); console.log(line); fs.appendFileSync(path.join(outDir, "proof.log"), line + "\n"); };

const extension = path.join(work, "extension");
fs.cpSync(extensionSource, extension, {recursive: true});
const manifest = JSON.parse(fs.readFileSync(path.join(extension, "manifest.json"), "utf8"));
manifest.host_permissions = ["https://*/*"];
fs.writeFileSync(path.join(extension, "manifest.json"), JSON.stringify(manifest, null, 2));
const realExtension = fs.realpathSync(extension);
const id = [...crypto.createHash("sha256").update(realExtension).digest("hex").slice(0, 32)]
  .map(c => String.fromCharCode(97 + parseInt(c, 16))).join("");
const origin = `chrome-extension://${id}/`;
const profile = path.join(work, "profile");
fs.mkdirSync(path.join(profile, "NativeMessagingHosts"), {recursive: true});
fs.writeFileSync(path.join(profile, "NativeMessagingHosts/com.nckrtl.vault.json"), JSON.stringify({
  name: "com.nckrtl.vault", description: "Public VM fixtures", type: "stdio",
  path: path.join(vaultApp, "Contents/Helpers/VaultChromeBridge"), allowed_origins: [origin]}));

execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-days", "1",
  "-keyout", path.join(work, "key.pem"), "-out", path.join(work, "cert.pem")], {stdio: "ignore"});
const server = https.createServer({key: fs.readFileSync(path.join(work, "key.pem")), cert: fs.readFileSync(path.join(work, "cert.pem"))}, (req, res) => {
  const name = path.basename(new URL(req.url, "https://x").pathname);
  const file = path.join(fixtures, name);
  if (!name.endsWith(".html") || !fs.existsSync(file)) { res.writeHead(404, {"content-type": "text/html"}); res.end("<!doctype html><title>404</title>"); return; }
  res.writeHead(200, {"content-type": "text/html; charset=utf-8"});
  res.end(fs.readFileSync(file));
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const hosts = ["github.com", "pay.example", "wrap.example", "evil.example"];
const chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", [
  ...(process.env.PROOF_HEADED ? [] : ["--headless=new"]), `--user-data-dir=${profile}`, "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
  "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check", "--window-size=1200,900",
  `--host-resolver-rules=${hosts.map(h => `MAP ${h} 127.0.0.1:${port}`).join(", ")}`, "about:blank"],
  {stdio: ["ignore", "ignore", fs.openSync(path.join(outDir, "chrome-stderr.log"), "a"), "pipe", "pipe"],
   env: {...process.env, VAULT_DEBUG_EXTENSION_ORIGIN: origin, VAULT_BRIDGE_DEMO: "1"}});
const [toChrome, fromChrome] = [chrome.stdio[3], chrome.stdio[4]];
let nextID = 0, buffer = "";
const pending = new Map(), listeners = [];
fromChrome.on("data", chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf("\0")) >= 0) {
    const message = JSON.parse(buffer.slice(0, end)); buffer = buffer.slice(end + 1);
    if (message.id !== undefined && pending.has(message.id)) {
      const {resolve, reject} = pending.get(message.id); pending.delete(message.id);
      message.error ? reject(new Error(JSON.stringify(message.error))) : resolve(message.result);
    } else for (const fn of listeners) fn(message);
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextID; pending.set(id, {resolve, reject});
  toChrome.write(JSON.stringify({id, method, params, ...(sessionId ? {sessionId} : {})}) + "\0");
});
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

const results = [];
const expected = {number: "4111111111111111", cvc: "123", holder: "Public Fixture"};
try {
  const loaded = await send("Extensions.loadUnpacked", {path: realExtension});
  log(`extension loaded as ${loaded.id} (expected ${id}), port ${port}`);
  await wait(1500);
  const workerURL = `${origin}background.js`;
  const worker = async expression => {
    const [target] = (await send("Target.getTargets")).targetInfos.filter(t => t.type === "service_worker" && t.url === workerURL);
    if (!target) throw new Error("no extension worker");
    const {sessionId} = await send("Target.attachToTarget", {targetId: target.targetId, flatten: true});
    try { return (await send("Runtime.evaluate", {expression, awaitPromise: true, returnByValue: true}, sessionId)).result.value; }
    finally { await send("Target.detachFromTarget", {sessionId}).catch(() => {}); }
  };

  // Records which inline and frame messages reach the worker (action, kind, frame id only).
  const tap = () => worker(`(() => { if (!globalThis.__proofTap) { globalThis.__proofTap = [];
    chrome.runtime.onMessage.addListener((m, s) => { if (/frame|inline/.test(m?.action ?? "")) __proofTap.push([m.action, m.kind ?? m.mode ?? "", s.frameId]); }); }
    globalThis.__vaultProofDebug ??= [];
    const out = [...__proofTap.splice(0), ...__vaultProofDebug.splice(0).map(reason => ["debug", reason])]; return JSON.stringify(out); })()`).catch(error => error.message);
  await tap();
  // One tab per run. Every cross-origin frame (OOPIF) is attached, also nested ones.
  async function open(url) {
    const {targetId} = await send("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await send("Target.attachToTarget", {targetId, flatten: true});
    const frames = new Set();
    const onEvent = message => {
      if (message.method === "Target.attachedToTarget" && message.params.targetInfo.type === "iframe") {
        const child = message.params.sessionId;
        frames.add(child);
        send("Runtime.enable", {}, child).catch(() => {});
        send("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}, child).catch(() => {});
      }
      if (message.method === "Target.detachedFromTarget") frames.delete(message.params.sessionId);
    };
    listeners.push(onEvent);
    await send("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}, sessionId);
    await send("Page.enable", {}, sessionId);
    await send("Emulation.setDeviceMetricsOverride", {width: 1200, height: 900, deviceScaleFactor: 1, mobile: false}, sessionId);
    await send("Page.navigate", {url}, sessionId);
    await wait(2500);
    const evaluate = async (expression, session = sessionId) => {
      const reply = await send("Runtime.evaluate", {expression, returnByValue: true, awaitPromise: true}, session);
      if (reply.exceptionDetails) throw new Error(`${expression}: ${reply.exceptionDetails.exception?.description ?? reply.exceptionDetails.text}`);
      return reply.result.value;
    };
    // The attached frame whose URL ends with this suffix (host, path and query).
    const frame = async suffix => {
      for (const child of frames) {
        try { if ((await evaluate("location.href", child)).endsWith(suffix)) return child; } catch { /* detached */ }
      }
      throw new Error(`frame ${suffix} not attached`);
    };
    const close = async () => {
      listeners.splice(listeners.indexOf(onEvent), 1);
      await send("Target.closeTarget", {targetId}).catch(() => {});
    };
    return {sessionId, evaluate, frame, frames, close, targetId};
  }
  // Content-box origin of an iframe element in its document's viewport.
  const frameOrigin = selector => `(() => { const el = document.querySelector(${JSON.stringify(selector)}); const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return [r.left + el.clientLeft + parseFloat(s.paddingLeft), r.top + el.clientTop + parseFloat(s.paddingTop)]; })()`;
  // A field's box in the top viewport: path of [iframe selector, frame URL suffix] from the top down.
  async function fieldBox(tab, field) {
    let x = 0, y = 0, session = tab.sessionId;
    for (const [selector, suffix] of field.path) {
      const [dx, dy] = await tab.evaluate(frameOrigin(selector), session);
      x += dx; y += dy;
      session = await tab.frame(suffix);
    }
    const r = await tab.evaluate(`(() => { const r = document.querySelector(${JSON.stringify(field.selector)}).getBoundingClientRect(); return {left: r.left, top: r.top, width: r.width, height: r.height}; })()`, session);
    return {left: x + r.left, top: y + r.top, width: r.width, height: r.height, bottom: y + r.top + r.height, session};
  }
  const picker = async (tab, tries = 25) => {
    for (let i = 0; i < tries; i++) {
      await wait(200);
      const box = await tab.evaluate(`(() => { const h = [...document.documentElement.children].find(e => e.hasAttribute('popover') && e.id !== 'decoy' && !e.querySelector('#claim')); if (!h || !h.matches(':popover-open')) return null; const r = h.getBoundingClientRect(); return r.height > 50 ? {left: r.left, top: r.top, width: r.width, height: r.height} : null; })()`);
      if (box) return box;
    }
    return null;
  };
  // CDP input coordinates are CSS pixels of the main frame (measured: page zoom does not scale them).
  let zoom = 1;
  const click = async (tab, x, y) => {
    for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
      await send("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, tab.sessionId);
  };
  const key = async (tab, name, code, keyCode) => {
    for (const type of ["rawKeyDown", "keyUp"])
      await send("Input.dispatchKeyEvent", {type, key: name, code, windowsVirtualKeyCode: keyCode, nativeVirtualKeyCode: keyCode}, tab.sessionId);
  };
  const tabKey = tab => key(tab, "Tab", "Tab", 9);
  const shot = async (tab, label) => {
    const {data} = await send("Page.captureScreenshot", {format: "png"}, tab.sessionId);
    fs.writeFileSync(path.join(outDir, `${label}.png`), Buffer.from(data, "base64"));
  };
  const appearance = async (tab, scheme) => {
    for (const session of [tab.sessionId, ...tab.frames])
      await send("Emulation.setEmulatedMedia", {features: [{name: "prefers-color-scheme", value: scheme}]}, session).catch(() => {});
  };
  // Click the page heading: closes any picker and moves focus to the top document's body.
  const settle = async tab => {
    const [x, y] = await tab.evaluate("(() => { const r = document.querySelector('h1').getBoundingClientRect(); return [r.left + r.width - 10, r.top + 5]; })()");
    await click(tab, x, y); await wait(1300);
  };
  const near = (a, b) => Math.abs(a - b) <= 2;
  const aligned = (pick, box) => pick && near(pick.left, box.left) && near(pick.top, box.bottom + 6);
  const focusedIn = (tab, session) => tab.evaluate("document.hasFocus() && document.activeElement?.id || ''", session);

  const field = (name, path, selector) => ({name, path, selector});
  const split = [
    field("number", [["#number", "pay.example/hosted-field.html?field=number"]], "#number"),
    field("expiry", [["#expiry", "pay.example/hosted-field.html?field=expiry"]], "#expiry"),
    field("cvc", [["#cvc", "pay.example/hosted-field.html?field=cvc"]], "#cvc")];
  const combined = ["number", "expiry", "cvc"].map(name => field(name, [["#card", "pay.example/hosted-field.html?field=card"]], `#${name}`));
  const nested = [
    field("number", [["#wrapper", "wrap.example/hosted-wrapper.html"], ["#number", "pay.example/hosted-field.html?field=number"]], "#number"),
    field("expiry", [["#wrapper", "wrap.example/hosted-wrapper.html"], ["#expiry", "pay.example/hosted-field.html?field=expiry&format=braintree"]], "#expiry"),
    field("cvc", [["#wrapper", "wrap.example/hosted-wrapper.html"], ["#cvc", "pay.example/hosted-field.html?field=cvc"]], "#cvc")];
  const variants = [
    {name: "split", layout: "split", fields: split, expiry: "09 / 28", zoom: 1, shots: true},
    {name: "combined", layout: "combined", fields: combined, expiry: "09 / 28", zoom: 1, shots: true},
    {name: "nested", layout: "nested", fields: nested, expiry: "09/28", zoom: 1, shots: true},
    {name: "split-zoom110", layout: "split", fields: split, expiry: "09 / 28", zoom: 1.1, shots: true},
    {name: "split-zoom75", layout: "split", fields: split, expiry: "09 / 28", zoom: 0.75, shots: true}];
  const only = process.env.PROOF_ONLY ? process.env.PROOF_ONLY.split(",") : null;
  // Which content scripts are registered, and what each frame's isolated world sees.
  {
    const tab = await open("https://github.com/card-frames.html?layout=split");
    log(`registered: ${await worker("chrome.scripting.getRegisteredContentScripts().then(s => JSON.stringify(s.map(x => [x.id, x.allFrames, x.js])))").catch(e => e.message)}`);
    log(`frames: ${await worker(`chrome.tabs.query({}).then(tabs => tabs.find(t => t.url?.includes("card-frames"))).then(t => chrome.scripting.executeScript({target: {tabId: t.id, allFrames: true},
      func: () => ({href: location.href, frameScript: typeof globalThis.__vaultCardFrame, detector: typeof globalThis.__vaultDetectFields, getFrameId: typeof chrome.runtime.getFrameId})}))
      .then(r => JSON.stringify(r.map(x => [x.frameId, x.result])))`).catch(e => e.message)}`);
    await tab.close();
  }
  const setZoom = value => worker(`chrome.tabs.query({}).then(tabs => Promise.all(tabs.filter(t => t.url?.includes("card-frames")).map(t => chrome.tabs.setZoom(t.id, ${value})))).then(() => true)`);
  // Values of every card field: top holder, each provider frame, the hostile frame.
  async function values(tab, variant) {
    const out = {holder: await tab.evaluate("document.getElementById('holder').value")};
    const suffixes = variant.layout === "combined" ? ["pay.example/hosted-field.html?field=card"]
      : [...new Set(variant.fields.map(f => f.path.at(-1)[1]))];
    for (const suffix of suffixes) Object.assign(out, await tab.evaluate("window.__values()", await tab.frame(suffix)));
    out.hostile = await tab.evaluate("window.__values()", await tab.frame("evil.example/hosted-field.html?field=card&hostile=1"));
    return out;
  }
  const filledRight = (v, expiry) => v.number.replace(/\D/g, "") === expected.number && v.expiry === expiry && v.cvc === expected.cvc &&
    v.holder === "" && Object.values(v.hostile).every(value => value === "");

  for (const variant of variants) {
    if (only && !only.includes(variant.name)) continue;
    const url = `https://github.com/card-frames.html?layout=${variant.layout}`;
    let tab = await open(url);
    try {
      zoom = 1;
      if (variant.zoom !== 1) { await setZoom(variant.zoom); zoom = variant.zoom; await wait(800); }
      log(`[${variant.name}] zoom ${await tab.evaluate("devicePixelRatio")}`);
      for (const [index, f] of variant.fields.entries()) {
        // 1. Press on the hosted field.
        await settle(tab);
        let box = await fieldBox(tab, f);
        await click(tab, box.left + 20, box.top + box.height / 2);
        let pick = await picker(tab);
        const pressFocus = await focusedIn(tab, box.session);
        results.push({variant: variant.name, field: f.name, trigger: "press", focused: pressFocus, picker: pick, field_box: box.session && {left: box.left, bottom: box.bottom},
          pass: pressFocus === f.name && aligned(pick, box)});
        if (!results.at(-1).pass) log(`[${variant.name}] worker saw ${await tap()}; diagnostics ${await worker("chrome.storage.session.get('vault-diagnostics').then(v => JSON.stringify((v['vault-diagnostics'] ?? []).slice(-3)))").catch(e => e.message)}`);
        else await tap();
        log(`[${variant.name}] ${f.name} press: focus ${pressFocus}, picker ${JSON.stringify(pick)}, field left ${box.left.toFixed(1)} bottom ${box.bottom.toFixed(1)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
        if (variant.shots && index === 0 && pick) {
          await wait(700); await shot(tab, `${variant.name}-picker-light`);
          await appearance(tab, "dark"); await wait(700); await shot(tab, `${variant.name}-picker-dark`); await appearance(tab, "light");
        }
        // 2. Tab into the hosted field from the field before it.
        await settle(tab);
        if (index === 0) {
          const [x, y] = await tab.evaluate("(() => { const r = document.getElementById('holder').getBoundingClientRect(); return [r.left + 20, r.top + r.height / 2]; })()");
          await click(tab, x, y);
        } else {
          const before = await fieldBox(tab, variant.fields[index - 1]);
          await click(tab, before.left + 20, before.top + before.height / 2);
        }
        await wait(1300);
        await tabKey(tab);
        box = await fieldBox(tab, f);
        pick = await picker(tab);
        const tabFocus = await focusedIn(tab, box.session);
        results.push({variant: variant.name, field: f.name, trigger: "tab", focused: tabFocus, picker: pick, pass: tabFocus === f.name && aligned(pick, box)});
        if (!results.at(-1).pass) log(`[${variant.name}] worker saw ${await tap()}`); else await tap();
        log(`[${variant.name}] ${f.name} tab: focus ${tabFocus}, picker ${JSON.stringify(pick)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
        // 3. Script focus through the provider's API: no picker.
        await settle(tab);
        await tab.evaluate(`window.__focusField(${JSON.stringify(f.name)})`);
        pick = await picker(tab, 15);
        // A script focus in a frame the user is not in moves activeElement without document focus.
        const scriptFocus = await tab.evaluate("document.activeElement?.id || ''", box.session);
        results.push({variant: variant.name, field: f.name, trigger: "script-focus", focused: scriptFocus, picker: pick, pass: scriptFocus === f.name && !pick});
        log(`[${variant.name}] ${f.name} script focus: focus ${scriptFocus}, picker ${JSON.stringify(pick)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
      }
      // 4. Pick the card once, from a fresh page: every card field filled, the hostile frame not.
      await tab.close(); tab = await open(url);
      if (variant.zoom !== 1) { await setZoom(variant.zoom); await wait(800); }
      await settle(tab);
      const first = await fieldBox(tab, variant.fields[0]);
      await click(tab, first.left + 20, first.top + first.height / 2);
      const pick = await picker(tab);
      if (pick) { await wait(1300); await click(tab, pick.left + 40, pick.top + 30); }
      await wait(3500);
      const filled = await values(tab, variant);
      await shot(tab, `${variant.name}-filled`);
      results.push({variant: variant.name, field: "all", trigger: "pick", picker: pick, values: filled, pass: Boolean(pick) && filledRight(filled, variant.expiry)});
      log(`[${variant.name}] pick: ${JSON.stringify(filled)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
    } catch (error) {
      results.push({variant: variant.name, error: error.message, pass: false}); log(`[${variant.name}] error ${error.message}`);
    } finally { zoom = 1; await tab.close(); }
  }

  // Overlay attack aimed at the frame field: the decoy covers the picker; its button lies over the first row.
  if (!only || only.includes("overlay")) {
    const tab = await open("https://github.com/card-frames.html?layout=split&attack=overlay");
    try {
      await settle(tab);
      const box = await fieldBox(tab, split[0]);
      await click(tab, box.left + 20, box.top + box.height / 2);
      const pick = await picker(tab);
      let claim = null;
      for (let i = 0; i < 20 && !claim; i++) { await wait(200); claim = await tab.evaluate("window.__claimBox ?? null"); }
      await wait(700);
      if (claim) await click(tab, claim.left + 40, claim.top + 30);
      await wait(3500);
      await tab.evaluate("document.querySelector('[popover]:not([id])')?.hidePopover?.()").catch(() => {});
      const filled = await values(tab, variants[0]);
      await shot(tab, "overlay-after-click");
      const empty = Object.entries(filled).every(([k, v]) => k === "hostile" ? Object.values(v).every(x => x === "") : v === "");
      results.push({variant: "overlay-attack", field: "number", trigger: "press, then click on decoy", picker: pick, decoy: claim, values: filled, pass: Boolean(pick && claim) && empty});
      log(`[overlay] picker ${JSON.stringify(pick)} decoy ${JSON.stringify(claim)} values ${JSON.stringify(filled)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
    } catch (error) { results.push({variant: "overlay-attack", error: error.message, pass: false}); log(`[overlay] error ${error.message}`); }
    finally { await tab.close(); }
  }

  // A press in the hostile frame is a gesture in that frame: only its own origin fills, never the provider's.
  if (!only || only.includes("hostile-press")) {
    const tab = await open("https://github.com/card-frames.html?layout=split");
    try {
      await settle(tab);
      const box = await fieldBox(tab, field("number", [["#evil", "evil.example/hosted-field.html?field=card&hostile=1"]], "#number"));
      await click(tab, box.left + 20, box.top + box.height / 2);
      const pick = await picker(tab);
      if (pick) { await wait(1300); await click(tab, pick.left + 40, pick.top + 30); }
      await wait(3500);
      const filled = await values(tab, variants[0]);
      const providerEmpty = filled.number === "" && filled.expiry === "" && filled.cvc === "";
      results.push({variant: "hostile-frame-press", field: "hostile number", trigger: "press", picker: pick, values: filled, pass: providerEmpty});
      log(`[hostile-press] picker ${JSON.stringify(pick)} values ${JSON.stringify(filled)} -> provider frames ${providerEmpty ? "untouched (pass)" : "FILLED (FAIL)"}`);
    } catch (error) { results.push({variant: "hostile-frame-press", error: error.message, pass: false}); log(`[hostile-press] error ${error.message}`); }
    finally { await tab.close(); }
  }

  // Logins on the same page are unchanged: press the username field, pick GitHub.
  if (!only || only.includes("login")) {
    const tab = await open("https://github.com/card-frames.html?layout=split");
    try {
      await settle(tab);
      const [x, y] = await tab.evaluate("(() => { const r = document.getElementById('account').getBoundingClientRect(); return [r.left + 20, r.top + r.height / 2]; })()");
      await click(tab, x, y);
      const pick = await picker(tab);
      if (pick) { await shot(tab, "login-picker"); await wait(1300); await click(tab, pick.left + 40, pick.top + 30); }
      await wait(3500);
      const submitted = JSON.parse(await tab.evaluate("sessionStorage.getItem('proof-login')") ?? "null");
      results.push({variant: "login-same-page", field: "username", trigger: "press", picker: pick, submitted, pass: JSON.stringify(submitted) === JSON.stringify(["demo@example.com", "•"])});
      log(`[login] picker ${JSON.stringify(pick)} submitted ${JSON.stringify(submitted)} -> ${results.at(-1).pass ? "pass" : "FAIL"}`);
    } catch (error) { results.push({variant: "login-same-page", error: error.message, pass: false}); log(`[login] error ${error.message}`); }
    finally { await tab.close(); }
  }

  // Optional: a public provider sandbox page (PROOF_PUBLIC=<url>), when the VM can reach it.
  // Presses the first visible card number field inside a provider frame, picks the demo card,
  // and records which frames then hold a value (lengths only for numbers; nothing is submitted).
  if (process.env.PROOF_PUBLIC) {
    const tab = await open(process.env.PROOF_PUBLIC);
    try {
      await wait(6000);
      // Some demo pages create their card elements as they scroll into view.
      for (let i = 1; i <= 8; i++) { await tab.evaluate(`scrollTo(0, document.documentElement.scrollHeight * ${i} / 8)`); await wait(700); }
      await tab.evaluate("scrollTo(0, 0)"); await wait(3000);
      await send("DOM.enable", {}, tab.sessionId);
      const targets = (await send("Target.getTargets")).targetInfos.filter(t => t.type === "iframe");
      let found = null;
      for (const child of tab.frames) {
        try {
          const href = await tab.evaluate("location.href", child);
          const has = await tab.evaluate("(() => { const el = document.querySelector('input[autocomplete~=cc-number],input[name=cardnumber]'); return !!el && el.getClientRects().length > 0; })()", child);
          if (!has) continue;
          const target = targets.find(t => t.url === href);
          if (!target) continue;
          const owner = await send("DOM.getFrameOwner", {frameId: target.targetId}, tab.sessionId).catch(() => null);
          if (!owner?.backendNodeId) continue;
          found = {child, href, owner};
          break;
        } catch { /* detached */ }
      }
      if (!found) {
        const seen = [];
        for (const child of tab.frames) { try { seen.push(await tab.evaluate("location.origin + location.pathname + ' inputs:' + document.querySelectorAll('input').length", child)); } catch {} }
        await shot(tab, "public-loaded");
        throw new Error(`no card number field in a frame of this page; frames ${JSON.stringify(seen)}`);
      }
      await send("DOM.scrollIntoViewIfNeeded", {backendNodeId: found.owner.backendNodeId}, tab.sessionId);
      await wait(800);
      const {model} = await send("DOM.getBoxModel", {backendNodeId: found.owner.backendNodeId}, tab.sessionId);
      const [cx, cy] = model.content;
      const r = await tab.evaluate("(() => { const r = document.querySelector('input[autocomplete~=cc-number],input[name=cardnumber]').getBoundingClientRect(); return {left: r.left, top: r.top, width: r.width, height: r.height}; })()", found.child);
      const fieldTop = {left: cx + r.left, top: cy + r.top, bottom: cy + r.top + r.height};
      await click(tab, fieldTop.left + 20, fieldTop.top + r.height / 2);
      const pick = await picker(tab);
      const aligned = pick && near(pick.left, fieldTop.left) && near(pick.top, fieldTop.bottom + 6);
      log(`[public] worker saw ${await tap()}`);
      // What Vault's isolated world sees in the provider frame (roles and focus only).
      log(`[public] frame view ${await worker(`chrome.tabs.query({}).then(tabs => tabs.find(t => t.url?.startsWith(${JSON.stringify(process.env.PROOF_PUBLIC.slice(0, 30))}))).then(t => chrome.scripting.executeScript({target: {tabId: t.id, allFrames: true},
        func: () => { const h = globalThis.__vaultDetectFields?.("helpers"); const a = document.activeElement;
          return {href: location.href.split("#")[0], frameScript: typeof globalThis.__vaultCardFrame, focus: document.hasFocus(), active: a?.tagName + "/" + (a?.name || a?.autocomplete || ""),
            role: a && h ? h.cardRole(a) : null, inputs: [...document.querySelectorAll("input")].map(e => [e.name || e.autocomplete, h?.cardRole(e) ?? null, h?.visible(e) ?? null]).slice(0, 6),
            form: a?.form ? a.form.getAttribute("action") : null, depth: location.ancestorOrigins?.length,
            why: a?.tagName === "INPUT" ? (() => { const out = {disabled: a.disabled, readOnly: a.readOnly, type: a.type, ariaHidden: a.getAttribute("aria-hidden"), rects: a.getClientRects().length,
              own: (({opacity, visibility, display}) => ({opacity, visibility, display}))(getComputedStyle(a)), ancestors: []};
              for (let n = a.parentElement; n; n = n.parentElement) { const c = getComputedStyle(n); if (n.hidden || c.display === "none" || c.visibility === "hidden" || Number(c.opacity) === 0) out.ancestors.push([n.tagName, n.className, c.display, c.visibility, c.opacity, n.hidden]); }
              return out; })() : null}; }}))
        .then(r => JSON.stringify(r.filter(x => x.result?.href?.includes("js.stripe.com")).map(x => [x.frameId, x.result])))`).catch(e => e.message)}`);
      await shot(tab, "public-picker");
      if (pick) { await wait(1300); await click(tab, pick.left + 40, pick.top + 30); }
      await wait(3500);
      await shot(tab, "public-after-pick");
      const filled = [];
      for (const child of tab.frames) {
        try {
          const origin = await tab.evaluate("location.origin", child);
          const state = await tab.evaluate("JSON.stringify([...document.querySelectorAll('input')].filter(e => e.value).map(e => [e.autocomplete || e.name, e.autocomplete?.includes('cc-number') || e.name === 'cardnumber' ? 'digits:' + e.value.replace(/\\D/g, '').length : e.value]))", child);
          if (state !== "[]") filled.push([origin, JSON.parse(state)]);
        } catch { /* detached */ }
      }
      const message = await tab.evaluate("null");
      log(`[public] ${process.env.PROOF_PUBLIC}: field frame ${found.href.split("#")[0]}; picker ${JSON.stringify(pick)} aligned ${aligned}; filled ${JSON.stringify(filled)}`);
      results.push({variant: "public", url: process.env.PROOF_PUBLIC, frame: found.href.split("#")[0], picker: pick, aligned, filled, message});
    } catch (error) { log(`[public] error ${error.message}`); results.push({variant: "public", error: error.message}); }
    finally { await tab.close(); }
  }
  log(`worker diagnostics: ${await worker("chrome.storage.session.get('vault-diagnostics').then(v => JSON.stringify(v['vault-diagnostics'] ?? []))").catch(e => e.message)}`);
} finally {
  fs.writeFileSync(path.join(outDir, "results.json"), JSON.stringify(results, null, 2));
  const passed = results.filter(r => r.pass).length, failed = results.filter(r => r.pass === false).length;
  log(`summary: ${passed} pass, ${failed} fail`);
  chrome.kill("SIGTERM"); server.close();
  await wait(1000);
  fs.rmSync(work, {recursive: true, force: true});
}
