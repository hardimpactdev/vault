import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {execFileSync} from 'node:child_process';
test('packaged Safari content keeps both field helpers callable and initializes capture listeners',()=>{
  execFileSync('python3',['Scripts/build-safari-resources.py', '--check'],{cwd:new URL('../..',import.meta.url)});
  const events=[];
  const context={browser:{runtime:{getManifest:()=>({version:'test'})}},crypto:webcrypto,
    document:{addEventListener:name=>events.push(name)},setTimeout:()=>1,clearTimeout(){}};
  vm.runInNewContext(fs.readFileSync(new URL('../../SafariExtension/Resources/content.js',import.meta.url),'utf8'),context);
  assert.equal(typeof context.__vaultPageFields,'function');
  assert.equal(typeof context.__vaultPasswordFields,'function');
  assert.equal(typeof context.__vaultPasswordCaptureDispose,'function');
  // The shared inline script reads these for step 1; content.js is loaded before it.
  assert.equal(typeof context.__vaultFormPolicy.allowedAction,'function');
  assert.equal(typeof context.__vaultAutoSubmit.submissionPlan,'function'); assert.equal(typeof context.__vaultAutoSubmit.decoy,'function');
  assert.ok(events.includes('submit')); assert.ok(events.includes('input'));
});

test("the Safari bundle protects generated passwords across reinjection and a form redraw", () => {
  const script = fs.readFileSync(new URL("../../SafariExtension/Resources/content.js", import.meta.url), "utf8");
  const location = new URL("https://example.com/account");
  const capture = [];
  class Form {
    isConnected = true; action = location.href; method = "post";
  }
  class Input {
    type = "password"; autocomplete = "new-password"; isConnected = true;
    getClientRects() { return [{}]; }
    get value() { return this.stored ?? ""; }
    set value(value) { this.stored = value; }
    dispatchEvent() { assert.equal(capture.length, 1); }
  }
  const input = new Input();
  input.form = new Form();
  input.form.elements = [input];
  const context = vm.createContext({browser: {runtime: {getManifest: () => ({version: "test"})}}, crypto: webcrypto,
    location, URL, Event, HTMLFormElement: Form, HTMLInputElement: Input,
    getComputedStyle: () => ({visibility: "visible", display: "block", opacity: "1"}),
    window: {addEventListener(type, fn, capturing) { if (type === "submit" && capturing) capture.push(fn); }},
    document: {visibilityState: "visible", activeElement: input, addEventListener() {}, removeEventListener() {}},
    setTimeout: () => 1, clearTimeout() {}});
  context.window.top = context.window;
  vm.runInContext(script, context);
  const credential = {password: "public-generated-password"};
  assert.equal(context.__vaultPasswordFields("generate-fill", location.href, credential).filled, true);
  vm.runInContext(script, context);
  const replacement = new Form();
  replacement.elements = [{type: "hidden", value: input.value}];
  input.value = "";
  input.isConnected = false;
  const event = {target: replacement, submitter: {getAttribute: name => name === "formmethod" ? "get" : null},
    preventDefault() { this.defaultPrevented = true; }};
  capture[0](event);
  assert.equal(event.defaultPrevented, true);
  assert.equal(replacement.elements[0].value, credential.password);
});
