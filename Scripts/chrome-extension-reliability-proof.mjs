#!/usr/bin/env node
// Real-Chrome proof for security-review/61 (VM only, public fixtures only): a cold worker,
// the page's sign-in click reaching Vault as explicit, and normal login and card fills.
// Drives Google Chrome over the DevTools pipe: loads an unpacked copy of an extension,
// serves Tests/Chrome/Fixtures over local HTTPS, and clicks with trusted input events.
//
//   node Scripts/chrome-extension-reliability-proof.mjs <ChromeExtension dir> <output dir> <Debug Vault.app> <Vault stderr log>
//
// The Debug Vault's stderr (launched with `open --stderr`) carries the fixture's
// "demo-assert" line: the native host reached the SDK sign step. Nothing is signed.
//
// The copy grants https://*/* at install (host_permissions) instead of the setup click.
// The native host manifest goes into the temporary profile only. The Debug Vault.app
// must already run with VAULT_UI_DEMO=1 VAULT_BRIDGE_DEMO=1 (public fixture vault).
import {spawn, execFileSync} from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import crypto from "node:crypto";
import os from "node:os";

const [extensionSource, outDir, vaultApp, vaultLog] = process.argv.slice(2).map(p => path.resolve(p));
const demoAsserts = () => { try { return (fs.readFileSync(vaultLog, "utf8").match(/demo-assert[^\n]*/g) ?? []); } catch { return []; } };
const fixtures = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../Tests/Chrome/Fixtures");
fs.mkdirSync(outDir, {recursive: true});
const work = fs.mkdtempSync(path.join(os.tmpdir(), "vault-overlay-proof-"));
const log = (...args) => { const line = args.join(" "); console.log(line); fs.appendFileSync(path.join(outDir, "proof.log"), line + "\n"); };

// Extension copy with host access granted at install.
const extension = path.join(work, "extension");
fs.cpSync(extensionSource, extension, {recursive: true});
const manifest = JSON.parse(fs.readFileSync(path.join(extension, "manifest.json"), "utf8"));
manifest.host_permissions = ["https://*/*"];
fs.writeFileSync(path.join(extension, "manifest.json"), JSON.stringify(manifest, null, 2));
const realExtension = fs.realpathSync(extension);
const id = [...crypto.createHash("sha256").update(realExtension).digest("hex").slice(0, 32)]
  .map(c => String.fromCharCode(97 + parseInt(c, 16))).join("");
const origin = `chrome-extension://${id}/`;

// Profile-local native host manifest for the Debug helper.
const profile = path.join(work, "profile");
fs.mkdirSync(path.join(profile, "NativeMessagingHosts"), {recursive: true});
fs.writeFileSync(path.join(profile, "NativeMessagingHosts/com.nckrtl.vault.json"), JSON.stringify({
  name: "com.nckrtl.vault", description: "Public VM fixtures", type: "stdio",
  path: path.join(vaultApp, "Contents/Helpers/VaultChromeBridge"), allowed_origins: [origin]}));

// Local HTTPS server: full documents as is, fragments wrapped in a page.
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-days", "1",
  "-keyout", path.join(work, "key.pem"), "-out", path.join(work, "cert.pem")], {stdio: "ignore"});
const server = https.createServer({key: fs.readFileSync(path.join(work, "key.pem")), cert: fs.readFileSync(path.join(work, "cert.pem"))}, (req, res) => {
  const name = path.basename(new URL(req.url, "https://x").pathname);
  const file = path.join(fixtures, name);
  if (!name.endsWith(".html") || !fs.existsSync(file)) { res.writeHead(404); res.end(); return; }
  const body = fs.readFileSync(file, "utf8");
  res.writeHead(200, {"content-type": "text/html; charset=utf-8"});
  res.end(body.trimStart().toLowerCase().startsWith("<!doctype") ? body :
    `<!doctype html><html><head><meta charset=utf-8><title>${name}</title><style>body{font:16px system-ui;margin:24px}input{display:block;width:320px;height:36px;margin:8px 0}</style></head><body>${body}</body></html>`);
});
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;

const chrome = spawn("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", [
  ...(process.env.PROOF_HEADED ? [] : ["--headless=new"]), `--user-data-dir=${profile}`, "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
  "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check", "--window-size=1200,900",
  `--host-resolver-rules=MAP github.com 127.0.0.1:${port}, MAP shop.example 127.0.0.1:${port}`, "about:blank"],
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
try {
  const loaded = await send("Extensions.loadUnpacked", {path: realExtension});
  log(`extension ${extensionSource} loaded as ${loaded.id} (expected ${id}), port ${port}`);
  await wait(1500);
  const workerURL = `${origin}background.js`;
  const workers = async () => (await send("Target.getTargets")).targetInfos.filter(t => t.type === "service_worker" && t.url === workerURL);
  // Chrome stops an idle worker after about 30 s. Wait for that (no debugger attached);
  // PROOF_CLOSE_WORKER=1 closes the worker target instead.
  // The page's own load messages can wake it again, so close until it stays gone for 3 s.
  const stopWorker = async () => {
    const started = Date.now();
    let goneSince = 0;
    while (Date.now() - started < 90000) {
      const running = await workers();
      if (running.length) {
        goneSince = 0;
        if (process.env.PROOF_CLOSE_WORKER) for (const worker of running) await send("Target.closeTarget", {targetId: worker.targetId}).catch(() => {});
      } else if (!goneSince) goneSince = Date.now();
      else if (Date.now() - goneSince >= 3000) break;
      await wait(250);
    }
    const stopped = (await workers()).length === 0;
    log(`worker ${stopped ? "stopped" : "still running"} after ${Math.round((Date.now() - started) / 1000)} s`);
    return stopped;
  };
  // The worker's own memory-only diagnostics (origins and error text only).
  const diagnostics = async () => {
    const [worker] = await workers();
    if (!worker) return "no worker";
    const {sessionId} = await send("Target.attachToTarget", {targetId: worker.targetId, flatten: true});
    const value = (await send("Runtime.evaluate", {expression: "chrome.storage.session.get('vault-diagnostics').then(v => JSON.stringify(v['vault-diagnostics'] ?? []))", awaitPromise: true, returnByValue: true}, sessionId)).result.value;
    await send("Target.detachFromTarget", {sessionId}).catch(() => {});
    return value;
  };
  // Records only the mode and choose flag of each native request the worker sends.
  const hookWorker = async () => {
    const [worker] = await workers();
    if (!worker) return false;
    const {sessionId} = await send("Target.attachToTarget", {targetId: worker.targetId, flatten: true});
    await send("Runtime.evaluate", {expression: `(() => { if (globalThis.__proofNative) return; globalThis.__proofNative = [];
      const connect = chrome.runtime.connectNative.bind(chrome.runtime);
      chrome.runtime.connectNative = host => { const port = connect(host); const post = port.postMessage.bind(port);
        port.postMessage = message => { __proofNative.push({mode: message.mode, choose: message.choose}); return post(message); }; return port; }; })()`}, sessionId);
    return {read: async () => (await send("Runtime.evaluate", {expression: "JSON.stringify(globalThis.__proofNative ?? [])", returnByValue: true}, sessionId)).result.value};
  };

  let run = async function (name, url, steps) {
    const {targetId} = await send("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await send("Target.attachToTarget", {targetId, flatten: true});
    const frames = [];
    const onEvent = message => {
      if (message.method === "Target.attachedToTarget" && message.sessionId === sessionId && message.params.targetInfo.type === "iframe") {
        frames.push(message.params.sessionId);
        send("Runtime.enable", {}, message.params.sessionId).catch(() => {});
        send("Runtime.runIfWaitingForDebugger", {}, message.params.sessionId).catch(() => {});
      }
    };
    listeners.push(onEvent);
    await send("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}, sessionId);
    await send("Page.enable", {}, sessionId);
    await send("Emulation.setDeviceMetricsOverride", {width: 1200, height: 900, deviceScaleFactor: 1, mobile: false}, sessionId);
    await send("Page.navigate", {url}, sessionId);
    await wait(2000);
    const evaluate = async expression => (await send("Runtime.evaluate", {expression, returnByValue: true}, sessionId)).result.value;
    const click = async (x, y) => {
      for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
        await send("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, sessionId);
    };
    const front = () => send("Page.bringToFront", {}, sessionId).catch(() => {});
    const key = type => send("Input.dispatchKeyEvent", {type, key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9}, sessionId);
    const shot = async label => {
      const {data} = await send("Page.captureScreenshot", {format: "png"}, sessionId);
      fs.writeFileSync(path.join(outDir, `${name}-${label}.png`), Buffer.from(data, "base64"));
    };
    const center = async selector => evaluate(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`);
    const context = {evaluate, click, key, front, shot, center, wait, log: (...a) => log(`[${name}]`, ...a)};
    try { results.push({name, ...(await steps(context))}); }
    catch (error) { results.push({name, error: error.message}); log(`[${name}] error ${error.message}`); }
    listeners.splice(listeners.indexOf(onEvent), 1);
    await send("Target.closeTarget", {targetId}).catch(() => {});
  };
  const picker = async ctx => {
    for (let i = 0; i < 50; i++) {
      await ctx.wait(200);
      const box = await ctx.evaluate(`(() => { const h = [...document.documentElement.children].find(e => e.hasAttribute('popover')); if (!h || !h.matches(':popover-open')) return null; const r = h.getBoundingClientRect(); return r.height > 50 ? {left: r.left, top: r.top, width: r.width, height: r.height} : null; })()`);
      if (box) return box;
    }
    return null;
  };
  // Focus a field (with a trusted click), optionally after stopping the worker; pick the first row.
  // A click sends two open requests (pointerdown and focus); Tab sends one, so a
  // dropped first request shows only there.
  const fillFlow = (selector, cold, keyboard = false) => async ctx => {
    if (keyboard) await ctx.evaluate("document.activeElement?.blur(); window.focus()");
    const stopped = cold ? await stopWorker() : null;
    if (cold) ctx.log(`worker stopped: ${stopped}`);
    if (keyboard) {
      for (const type of ["keyDown", "keyUp"]) await ctx.key(type);
      ctx.log(`Tab moved focus to ${await ctx.evaluate("document.activeElement?.id || document.activeElement?.tagName")}`);
    } else { const [x, y] = await ctx.center(selector); await ctx.click(x, y); }
    const box = await picker(ctx);
    ctx.log(`picker after first focus: ${JSON.stringify(box)}`);
    if (cold) ctx.log(`worker diagnostics: ${await diagnostics()}`);
    await ctx.shot("1-picker");
    if (!box) return {workerStopped: stopped, pickerOpened: false};
    await ctx.wait(1200);
    // A login fill submits the form, which replaces the page: record what it carried
    // (passwords masked) in sessionStorage, which survives the same-origin navigation.
    const masked = "[...document.querySelectorAll('input')].map(e => e.value ? (e.type === 'password' ? '•' : e.value) : '')";
    await ctx.evaluate(`document.addEventListener('submit', () => sessionStorage.setItem('proof-submitted', JSON.stringify(${masked})), true)`);
    await ctx.click(box.left + 40, box.top + 6 + 24);
    await ctx.wait(2500);
    const page = await ctx.evaluate("location.pathname");
    const submitted = JSON.parse(await ctx.evaluate("sessionStorage.getItem('proof-submitted')") ?? "null");
    const values = page.endsWith(".html") ? await ctx.evaluate(masked) : submitted;
    ctx.log(`after row click: page ${page}; form submitted with ${JSON.stringify(submitted)}; values ${JSON.stringify(values)}`);
    await ctx.shot("2-after-fill");
    return {workerStopped: stopped, pickerOpened: true, page, submitted, values, filled: (values ?? []).some(Boolean)};
  };
  // Click Authenticate (or let the page call get() itself) and watch what reaches Vault.
  // Vault's native passkey panel shows only while Chrome's window is focused; headless
  // Chrome has no focused window, so PROOF_HEADED=1 runs a real window and activates it.
  const passkeyFlow = ({cold = false, gesture = true}) => async ctx => {
    if (process.env.PROOF_HEADED) { await ctx.front(); await ctx.wait(500); }
    const stopped = cold ? await stopWorker() : null;
    if (cold) ctx.log(`worker stopped: ${stopped}`);
    const hook = cold ? null : await hookWorker();
    const before = demoAsserts().length;
    if (gesture) { const [x, y] = await ctx.center("#authenticate"); await ctx.click(x, y); ctx.log("clicked Authenticate"); }
    let state = "";
    for (let i = 0; i < 40; i++) {
      await ctx.wait(250);
      state = await ctx.evaluate("document.getElementById('result').textContent");
      if (demoAsserts().length > before || state.startsWith("rejected") || state.startsWith("signed")) break;
    }
    await ctx.wait(1500);
    state = await ctx.evaluate("document.getElementById('result').textContent");
    const native = hook ? JSON.parse(await hook.read()).filter(m => m.mode?.startsWith("passkey")) : null;
    const asserts = demoAsserts().slice(before);
    ctx.log(`page: ${state}; native requests: ${JSON.stringify(native)}; host sign step: ${JSON.stringify(asserts)}`);
    await ctx.shot("page");
    return {workerStopped: stopped, page: state, nativeRequests: native, signStep: asserts};
  };
  const only = process.env.PROOF_ONLY?.split(",");
  const originalRun = run;
  run = (name, ...rest) => !only || only.includes(name) ? originalRun(name, ...rest) : Promise.resolve();
  for (const attempt of [1, 2]) await run(`cold-login-tab-${attempt}`, "https://github.com/classic.html", fillFlow("#account", true, true));
  await run("cold-login-click", "https://github.com/classic.html", fillFlow("#account", true));
  // Fills first: the passkey fixture adds a password-less "Demo identity" login to the demo vault.
  await run("login-control-fill", "https://github.com/classic.html", fillFlow("#account", false));
  await run("card-control-fill", "https://shop.example/card-checkout.html", fillFlow("#pan", false));
  await run("cold-passkey-click", "https://github.com/passkey-signin.html", passkeyFlow({cold: true}));
  await run("passkey-click-explicit", "https://github.com/passkey-signin.html", passkeyFlow({}));
  await run("passkey-no-click-passive", "https://github.com/passkey-signin.html?auto=1", passkeyFlow({gesture: false}));
} finally {
  fs.writeFileSync(path.join(outDir, "results.json"), JSON.stringify(results, null, 2));
  log(JSON.stringify(results));
  chrome.kill("SIGTERM"); server.close();
  await wait(1000);
  fs.rmSync(work, {recursive: true, force: true});
}
