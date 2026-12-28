import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
import {otpOverlayFixture} from "./otp-overlay-fixture.mjs";
const source=await fs.readFile(new URL("../../ChromeExtension/inline.js",import.meta.url),"utf8");
const detectorSource = await fs.readFile(new URL("../../ChromeExtension/detector.js", import.meta.url), "utf8");
const pause=()=>new Promise(resolve=>setTimeout(resolve,8));
function content(fixture, automaticResult) {
  const requests=[];let runtimeListener;
  const scope={...fixture.scope,chrome:{runtime:{id:"test",getManifest:()=>({version:"fixture"}),getURL:p=>`chrome-extension://test/${p}`,
    async sendMessage(message){requests.push(message);if(message.action==="automatic-code" && automaticResult)return automaticResult();return message.action==="open-inline"?{token:"public-token"}:{};},
    onMessage:{addListener(fn){runtimeListener=fn;},removeListener(){}}}},MutationObserver:class{observe(){}disconnect(){}},
    addEventListener(){},removeEventListener(){},setTimeout,clearTimeout,setInterval,clearInterval};
  vm.createContext(scope);vm.runInContext(detectorSource + "\n" + source,scope);
  return {requests,scope,message:value=>runtimeListener(value)};
}
test("AuthKit OTP overlay triggers automatic-code and a code picker from focused field",async()=>{
  const fixture=otpOverlayFixture(),run=content(fixture);await pause();
  assert.ok(run.requests.some(r=>r.action==="automatic-code"));
  assert.ok(run.requests.some(r=>r.action==="open-inline"&&r.mode==="code"));
  assert.equal(fixture.frames.length,1);
  run.message({action:"show-feedback",message:"No code for this account. Choose another."});await pause();
  assert.ok(run.requests.some(r=>r.action==="open-inline"&&r.mode==="code"&&r.feedback==="No code for this account. Choose another."));
  run.scope.__vaultInline.dispose();
});
test("transparent noninteractive input never invokes automatic-code or an inline picker",async()=>{
  const fixture=otpOverlayFixture();fixture.scope.document.hitTarget=null;
  const run=content(fixture);await pause();
  assert.equal(run.requests.length,0);assert.equal(fixture.frames.length,0);run.scope.__vaultInline.dispose();
});


test("focus can enter picker, but Tab elsewhere and Escape dismiss it",async()=>{
  const fixture=otpOverlayFixture(),run=content(fixture);await pause();
  const frame=fixture.frames[0];
  fixture.listeners.get("focusout")({});
  fixture.scope.document.activeElement=frame.host;
  await pause();assert.equal(frame.removed,undefined);
  fixture.scope.document.activeElement={};
  fixture.listeners.get("focusin")({isTrusted:true,composedPath:()=>[fixture.scope.document.activeElement]});
  await pause();assert.equal(frame.removed,true);
  fixture.scope.document.activeElement=fixture.overlay;
  fixture.listeners.get("focusin")({isTrusted:true,composedPath:()=>[fixture.overlay]});await pause();
  const second=fixture.frames.at(-1);assert.equal(second.removed,undefined);
  fixture.listeners.get("keydown")({isTrusted:true,key:"Escape"});await pause();assert.equal(second.removed,true);
  run.scope.__vaultInline.dispose();
});
test("programmatic blur outside the field closes; native window focus loss preserving iframe does not",async()=>{
  const fixture=otpOverlayFixture(),run=content(fixture);await pause();
  const frame=fixture.frames[0];
  fixture.scope.document.activeElement=frame.host;
  fixture.listeners.get("focusout")({relatedTarget:null});await pause();assert.equal(frame.removed,undefined);
  fixture.scope.document.activeElement={};
  fixture.listeners.get("focusout")({relatedTarget:null});await pause();assert.equal(frame.removed,true);
  run.scope.__vaultInline.dispose();
});
test("resize message is bounded and requires the current picker token",async()=>{
  const fixture=otpOverlayFixture(),run=content(fixture);await pause();const frame=fixture.frames[0];
  run.message({action:"resize-inline",token:"wrong",height:120});assert.equal(frame.host.style.height,"60px");
  run.message({action:"resize-inline",token:"public-token",height:120});assert.equal(frame.host.style.height,"120px");
  run.message({action:"resize-inline",token:"public-token",height:900});
  // The field ends at 78; 6px below it to 8px above the bottom of the 800px viewport.
  assert.equal(frame.host.style.top,"84px");assert.equal(frame.host.style.height,"708px");
  for(const height of [NaN,Infinity,undefined,"300"]){run.message({action:"resize-inline",token:"public-token",height});assert.equal(frame.host.style.height,"708px");}
  run.message({action:"resize-inline",token:"public-token",height:-500});assert.equal(frame.host.style.height,"40px");
  run.scope.__vaultInline.dispose();
});

test("successful same-account OTP fill never opens the picker", async () => {
  const fixture=otpOverlayFixture();
  const run=content(fixture, async () => { await pause(); fixture.overlay.value="123456"; return {filled:true}; });
  await pause(); await pause();
  assert.equal(run.requests.filter(r=>r.action==="automatic-code").length,1);
  assert.equal(run.requests.some(r=>r.action==="open-inline"),false);
  assert.equal(fixture.frames.length,0);
  run.message({action:"inspect-code"}); await pause();
  assert.equal(run.requests.some(r=>r.action==="open-inline"),false);
  run.scope.__vaultInline.dispose();
});

test("native unlock survives passive focus churn until the user dismisses it", async () => {
  const fixture = otpOverlayFixture(), run = content(fixture);
  await pause();
  const frame = fixture.frames[0];
  run.message({action: "inline-unlock", token: "public-token", active: true});
  fixture.scope.document.activeElement = {};
  fixture.listeners.get("focusout")({relatedTarget: null});
  fixture.listeners.get("focusin")({isTrusted: true, composedPath: () => [fixture.scope.document.activeElement]});
  await pause();
  assert.equal(frame.removed, undefined);
  fixture.listeners.get("keydown")({isTrusted: true, key: "Escape"});
  assert.equal(frame.removed, true);
  run.scope.__vaultInline.dispose();
});
