#!/usr/bin/env node
// Real-DOM proof for form property shadowing (named controls such as <input name="action">).
// Runs headless Chrome with a temporary profile; never touches a user profile.
//   node Scripts/chrome-form-shadowing-proof.mjs <repo root>
import {spawn, execFileSync} from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import https from "node:https";
const root = process.argv[2];
const work = fs.mkdtempSync(path.join(os.tmpdir(), "vault-shadow-"));
execFileSync("openssl", ["req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-days","1","-keyout",`${work}/k.pem`,"-out",`${work}/c.pem`], {stdio:"ignore"});
const script = name => fs.readFileSync(`${root}/${name}`, "utf8")
  .replace(/^import "\.\/([a-z-]+\.js)";$/gm, (_, file) => fs.readFileSync(`${root}/ChromeExtension/${file}`, "utf8"))
  .replace(/export function (\w+)\(/, "globalThis.__$1 = function $1(");
const lib = script("ChromeExtension/fields.js") + ";\n" + script("SafariExtension/password-fields.js") + ";\n";
const server = https.createServer({key: fs.readFileSync(`${work}/k.pem`), cert: fs.readFileSync(`${work}/c.pem`)}, (req, res) => {
  res.writeHead(200, {"content-type":"text/html"}); res.end("<!doctype html><body></body>"); });
await new Promise(r => server.listen(0, "127.0.0.1", r));
const url = `https://localhost:${server.address().port}/login`;
const chrome = spawn(process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new", `--user-data-dir=${work}/profile`,
  "--remote-debugging-port=0", "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check", "about:blank"], {stdio: "ignore"});
let ws;
let ok = false;
try {
  const portFile = `${work}/profile/DevToolsActivePort`;
  for (let i = 0; i < 100 && !fs.existsSync(portFile); i++) await new Promise(r => setTimeout(r, 100));
  const [port] = fs.readFileSync(portFile, "utf8").split("\n");
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws = new WebSocket(targets.find(t => t.type === "page").webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  let id = 0; const pending = new Map();
  ws.onmessage = m => { const d = JSON.parse(m.data); pending.get(d.id)?.(d); };
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({id: i, method, params})); });
  await send("Page.enable"); await send("Page.navigate", {url}); await new Promise(r => setTimeout(r, 1000));
  const evaluate = async expr => { const r = await send("Runtime.evaluate", {expression: expr, awaitPromise: true, returnByValue: true}); if (r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails)); return r.result.result.value; };
  await evaluate(lib);
  const results = await evaluate(`(async () => {
    const cred = {mode: "login", username: "public@example.com", password: "public-password"};
    const out = []; const safe = f => { try { return f(); } catch (e) { return {error: "threw " + e.message}; } };
    const mount = (attrs, names) => {
      delete globalThis.__vaultLoginSubmission;
      document.body.innerHTML = '<form ' + attrs + '><input type="email" autocomplete="username"><input type="password" autocomplete="current-password">' +
        names.map(n => '<input type="hidden" name="' + n + '" value="x">').join("") + '<button type="submit">Sign in</button></form>';
      return document.querySelector("form");
    };
    const sets = [["action"], ["method"], ["elements"], ["action","method","elements","target","getAttribute","querySelectorAll","contains","parentElement","ownerDocument","addEventListener"]];
    for (const dest of ["https://attacker.invalid/collect", "http://" + location.host + "/collect"]) for (const names of sets) {
      const form = mount('action="' + dest + '" method="post"', names);
      const shadowed = typeof form.action !== "string" || typeof form.method !== "string" || typeof form.elements.length !== "number" || typeof form.getAttribute !== "function";
      const r = safe(() => __pageFields("login", location.href, cred, {submissionToken: "t"}));
      out.push({case: "refuse " + dest + " " + names, shadowed, ok: !!r.error && form.querySelector("[type=password]").value === ""});
    }
    for (const names of sets) {
      const form = mount('action="/session"', names);
      const r = safe(() => __pageFields("login", location.href, cred));
      let prevented = null;
      const after = e => { prevented = e.defaultPrevented; e.preventDefault(); };
      window.addEventListener("submit", after);
      form.requestSubmit(form.querySelector("button"));
      window.removeEventListener("submit", after);
      out.push({case: "GET guard " + names, ok: r.filled === true && prevented === true && form.querySelector("[type=password]").value === ""});
    }
    {
      const form = mount('action="/session" method="post"', ["action","method","elements","target","querySelectorAll","contains","parentElement","ownerDocument","addEventListener"]);
      const r = safe(() => __pageFields("login", location.href, cred, {submissionToken: "t"}));
      const plan = globalThis.__vaultLoginSubmission;
      out.push({case: "same-origin POST fill + plan", ok: r.canSubmit === true && plan?.action === location.origin + "/session" && plan.method === "post" && plan.target === ""});
      delete globalThis.__vaultLoginSubmission;
    }
    for (const [attrs, names, save] of [['action="/account" method="post"', ["action","method","elements","getAttribute"], true],
        ['action="https://attacker.invalid/a" method="post"', ["action","method"], false], ['action="/account" method="get"', ["method","elements"], false]]) {
      const form = mount(attrs, names);
      form.querySelector("[type=email]").value = "public@example.com"; form.querySelector("[type=password]").value = "public-password";
      delete globalThis.__vaultPasswordForm;
      const r = safe(() => __passwordFields("capture-password", location.href, null, {form}));
      out.push({case: "Safari capture " + attrs + " " + names, ok: save ? r.password === "public-password" : !!r.error});
    }
    return out;
  })()`);
  for (const r of results) console.log(r.ok ? "PASS" : "FAIL", r.case, r.shadowed === undefined ? "" : "shadowed=" + r.shadowed);
  ok = results.every(r => r.ok);
} finally {
  ws?.close(); chrome.kill(); server.close();
  fs.rmSync(work, {recursive: true, force: true});
}
process.exit(ok ? 0 : 1);
