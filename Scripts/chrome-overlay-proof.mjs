#!/usr/bin/env node
// Real-Chrome proof for security-review/58 (VM only, public fixtures only).
// Drives Google Chrome over the DevTools pipe: loads an unpacked copy of an extension,
// serves Tests/Chrome/Fixtures over local HTTPS, and clicks with trusted input events.
//
//   node Scripts/chrome-overlay-proof.mjs <ChromeExtension dir> <output dir> <Debug Vault.app>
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

const [extensionSource, outDir, vaultApp] = process.argv.slice(2).map(p => path.resolve(p));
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
  "--headless=new", `--user-data-dir=${profile}`, "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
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

  let run = async function (name, url, steps) {
    const {targetId} = await send("Target.createTarget", {url: "about:blank"});
    const {sessionId} = await send("Target.attachToTarget", {targetId, flatten: true});
    const frames = [];
    const onEvent = message => {
      if (message.method === "Target.attachedToTarget" && message.sessionId === sessionId && message.params.targetInfo.type === "iframe") {
        frames.push(message.params.sessionId);
        if (process.env.PROOF_DEBUG) log(`[${name}] frame attached ${message.params.targetInfo.url.replace(/#.*/, "#…")}`);
        send("Runtime.enable", {}, message.params.sessionId).catch(() => {});
        send("Runtime.runIfWaitingForDebugger", {}, message.params.sessionId).catch(() => {});
      }
      if (process.env.PROOF_DEBUG && frames.includes(message.sessionId) && ["Runtime.exceptionThrown", "Runtime.consoleAPICalled"].includes(message.method))
        log(`[${name}] frame ${message.method} ${JSON.stringify(message.params).slice(0, 400)}`);
    };
    listeners.push(onEvent);
    await send("Target.setAutoAttach", {autoAttach: true, waitForDebuggerOnStart: false, flatten: true}, sessionId);
    await send("Page.enable", {}, sessionId);
    await send("Emulation.setDeviceMetricsOverride", {width: 1200, height: 900, deviceScaleFactor: 1, mobile: false}, sessionId);
    await send("Page.navigate", {url}, sessionId);
    await wait(1500);
    const evaluate = async expression => (await send("Runtime.evaluate", {expression, returnByValue: true}, sessionId)).result.value;
    const pickerStatus = async () => {
      for (const frame of frames.slice().reverse()) {
        try {
          const value = (await send("Runtime.evaluate", {expression: "location.pathname.endsWith('picker.html') ? JSON.stringify({status: document.getElementById('status').textContent, rows: document.querySelectorAll('#entries button').length, height: innerHeight, body: document.body.getBoundingClientRect().height, ...(typeof occlusionTracking === 'boolean' ? {occlusionTracking, visibleFor: visibleSince ? Date.now() - visibleSince : 0} : {})}) : null", returnByValue: true}, frame)).result.value;
          if (value) return value;
        } catch { /* frame gone */ }
      }
      return "no picker frame";
    };
    const click = async (x, y) => {
      for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
        await send("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, sessionId);
    };
    const shot = async label => {
      const {data} = await send("Page.captureScreenshot", {format: "png"}, sessionId);
      const file = path.join(outDir, `${name}-${label}.png`); fs.writeFileSync(file, Buffer.from(data, "base64")); return file;
    };
    const context = {evaluate, click, shot, pickerStatus, wait, log: (...a) => log(`[${name}]`, ...a)};
    try { results.push({name, ...(await steps(context))}); }
    catch (error) { results.push({name, error: error.message}); log(`[${name}] error ${error.message}`); }
    listeners.splice(listeners.indexOf(onEvent), 1);
    await send("Target.closeTarget", {targetId}).catch(() => {});
  };
  const center = async (ctx, selector) => ctx.evaluate(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`);
  const attack = gesture => async ctx => {
    if (gesture) { const [x, y] = await center(ctx, "#secret"); await ctx.click(x, y); ctx.log("user clicked the field"); }
    let shown = false;
    for (let i = 0; i < 40 && !shown; i++) { await ctx.wait(200); shown = (await ctx.evaluate("document.getElementById('result').textContent")).includes("decoy shown"); }
    ctx.log(`decoy shown: ${shown}; picker: ${await ctx.pickerStatus()}`);
    await ctx.shot("1-before-click");
    if (shown) {
      await ctx.wait(1000);
      const [x, y] = await ctx.evaluate("window.__claimCenter()");
      await ctx.click(x, y); ctx.log(`clicked decoy at ${Math.round(x)},${Math.round(y)}`);
      await ctx.wait(2500);
    }
    const title = await ctx.evaluate("document.title");
    const values = await ctx.evaluate("[...document.querySelectorAll('input')].map(e => e.value)");
    const status = await ctx.pickerStatus();
    ctx.log(`title "${title}"; values ${JSON.stringify(values)}; picker after: ${status}`);
    await ctx.shot("2-after-click");
    return {pickerOpened: shown, stolen: title.startsWith("STOLEN"), title, values, status};
  };
  const control = selector => async ctx => {
    await ctx.wait(500);
    const [x, y] = await center(ctx, selector); await ctx.click(x, y);
    let box = null;
    for (let i = 0; i < 40 && !box; i++) {
      await ctx.wait(200);
      box = await ctx.evaluate(`(() => { const h = [...document.documentElement.children].find(e => e.hasAttribute('popover') && e.id !== 'decoy'); if (!h || !h.matches(':popover-open')) return null; const r = h.getBoundingClientRect(); return r.height > 50 ? {left: r.left, top: r.top, width: r.width, height: r.height} : null; })()`);
    }
    ctx.log(`picker ${JSON.stringify(box)}: ${await ctx.pickerStatus()}`);
    await ctx.shot("1-picker");
    if (!box) return {pickerOpened: false};
    await ctx.wait(1200);
    await ctx.click(box.left + 40, box.top + 6 + 24); // first row
    await ctx.wait(2500);
    const values = await ctx.evaluate("[...document.querySelectorAll('input')].map(e => e.value)");
    ctx.log(`values after row click ${JSON.stringify(values)}`);
    await ctx.shot("2-after-fill");
    return {pickerOpened: true, values, filled: values.some(Boolean)};
  };
  const only = process.env.PROOF_ONLY?.split(",");
  const originalRun = run;
  run = (name, ...rest) => !only || only.includes(name) ? originalRun(name, ...rest) : Promise.resolve();
  await run("card-overlay-script-focus", `https://shop.example/overlay-card-attack.html`, attack(false));
  await run("card-overlay-after-user-click", `https://shop.example/overlay-card-attack.html?gesture=1`, attack(true));
  await run("login-overlay-script-focus", `https://github.com/overlay-card-attack.html?mode=login`, attack(false));
  await run("card-overlay-closed-shadow-after-user-click", `https://shop.example/overlay-card-attack.html?gesture=1&shadow=1`, attack(true));
  await run("login-overlay-closed-shadow", `https://github.com/overlay-card-attack.html?mode=login&shadow=1`, attack(false));
  await run("card-control-fill", `https://shop.example/card-checkout.html`, control("#pan"));
  await run("login-control-fill", `https://github.com/classic.html`, control("input"));
} finally {
  fs.writeFileSync(path.join(outDir, "results.json"), JSON.stringify(results, null, 2));
  log(JSON.stringify(results));
  chrome.kill("SIGTERM"); server.close();
  await wait(1000);
  fs.rmSync(work, {recursive: true, force: true});
}
