import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import vm from "node:vm";
const source=await fs.readFile(new URL("../../ChromeExtension/picker.js",import.meta.url),"utf8");
function picker({occlusion=false}={}) {
  let receive,disconnect,hasFocus=false,clock=1000,observed=null;const timers=[];const messages=[],windowEvents={},parentMessages=[];
  const document={activeElement:null,hasFocus:()=>hasFocus};
  class Element {
    constructor(tag){this.tag=tag;this.children=[];this.events={};this.attributes={};this.hidden=false;this.classes=new Set();this.classList={add:name=>this.classes.add(name),toggle:(name,on)=>on?this.classes.add(name):this.classes.delete(name)};}
    append(...children){this.children.push(...children);}
    replaceChildren(...children){this.children=children;}
    setAttribute(key,value){this.attributes[key]=value;}
    addEventListener(name,fn){this.events[name]=fn;}
    focus(){document.activeElement=this;}
    querySelector(tag){return this.children.find(c=>c.tag===tag);}
    getBoundingClientRect(){return {height:this.height ?? 120};}
  }
  const ids={status:new Element("div"),unlock:new Element("button"),retry:new Element("button"),entries:new Element("div"),panel:new Element("div")};
  ids.retry.hidden=true;
  document.body=new Element("body");document.body.scrollHeight=120;
  document.getElementById=id=>ids[id];document.createElement=tag=>new Element(tag);document.createElementNS=(_,tag)=>new Element(tag);
  document.querySelectorAll=()=>[ids.unlock,...ids.entries.children.filter(c=>c.tag==="button")];
  const scope={document,parent:{postMessage:m=>parentMessages.push(m)},location:{hash:"#public-token"},chrome:{runtime:{connect:()=>({postMessage:m=>messages.push(m),
    onMessage:{addListener(fn){receive=fn;}},onDisconnect:{addListener(fn){disconnect=fn;}}})}},
    ResizeObserver:class{observe(){}},addEventListener(name,fn){windowEvents[name]=fn;},innerWidth:300,innerHeight:100,
    Date:{now:()=>clock},setTimeout:(fn,ms)=>timers.push({fn,at:clock+ms}),
    // Chrome exposes trackVisibility (IntersectionObserver v2); Safari does not.
    IntersectionObserver:class{constructor(fn,options){this.fn=fn;if(occlusion)this.trackVisibility=options.trackVisibility;}
      observe(){observed=this.fn;}disconnect(){}}};
  vm.createContext(scope);vm.runInContext(source,scope);
  const wait=ms=>{clock+=ms;for(const timer of timers.splice(0).sort((a,b)=>a.at-b.at)){if(timer.at<=clock)timer.fn();else timers.push(timer);}};
  return {ids,document,messages,parentMessages,windowEvents,receive,disconnect,wait,focus(value){hasFocus=value;},
    seen(isVisible,shown=1,frame=100){observed([{isVisible,boundingClientRect:{width:300,height:100},intersectionRect:{width:300,height:Math.min(frame,100*shown)}}]);},
    clipFrame(height){scope.innerHeight=height;},get observing(){return Boolean(observed);}};
}
const item={id:"public-id",name:"Public entry",username:"public@example.com",related:false,recent:true};
test("minimal rows use local key artwork and do not steal page focus",()=>{
  const p=picker();p.receive({status:"suggestions",suggestions:[item]});
  assert.equal(p.ids.status.textContent,"");assert.equal(p.ids.unlock.hidden,true);
  assert.equal(p.ids.entries.children.length,1);
  const row=p.ids.entries.children[0];assert.equal(row.tag,"button");assert.equal(row.children[0].children[0].tag,"svg");
  assert.equal(p.document.activeElement,null);
  p.wait(600);
  row.events.click({isTrusted:false});assert.ok(!p.messages.some(m=>m.action==="select"));
  row.events.click({isTrusted:true});assert.equal(p.messages.at(-1).action,"select");assert.equal(p.messages.at(-1).itemID,"public-id");
});
test("keyboard focus can enter rows and Escape closes without a visible dismiss button",()=>{
  const p=picker();p.receive({status:"suggestions",suggestions:[item]});
  p.document.activeElement=p.document.body;p.windowEvents.focus();
  assert.equal(p.document.activeElement,p.ids.entries.children[0]);
  p.windowEvents.keydown({key:"Escape",preventDefault(){}});assert.equal(p.messages.at(-1).action,"close");
});
test("empty and error states remain useful without header or account rows",()=>{
  const p=picker();p.receive({status:"suggestions",suggestions:[]});assert.equal(p.ids.status.textContent,"No matching login.");
  p.receive({status:"error",message:"Unlock cancelled."});assert.equal(p.ids.status.textContent,"Unlock cancelled.");
  assert.equal(p.ids.unlock.hidden,true);assert.equal(p.ids.retry.hidden,false);
});


test("picker requests passive load first and clears all account rows on shared lock",()=>{
  const p=picker();assert.equal(p.messages[0].action,"load");assert.equal(p.ids.unlock.hidden,true);
  p.receive({status:"suggestions",suggestions:[item]});assert.equal(p.ids.entries.children.length,1);
  p.receive({status:"locked"});assert.equal(p.ids.entries.children.length,0);assert.equal(p.ids.status.textContent,"");
  assert.equal(p.ids.unlock.hidden,false);p.wait(600);p.ids.unlock.events.click({isTrusted:true});assert.equal(p.messages.at(-1).action,"unlock");
});

test("disconnect clears secrets, sizes the recovery UI, and provides a trusted retry without claiming lock",()=>{
  const p=picker();p.receive({status:"suggestions",suggestions:[item]});
  p.ids.panel.height=93;
  p.disconnect();
  assert.equal(p.ids.entries.children.length,0);
  assert.equal(p.ids.unlock.hidden,true);
  assert.equal(p.ids.retry.hidden,false);
  assert.equal(p.ids.status.textContent,"Connection interrupted.");
  // Only the fixed recovery text is sized through the page; rows never are.
  assert.deepEqual(p.parentMessages.map(m=>({...m})),[{action:"vault-picker-disconnected",height:93}]);
  const before=p.parentMessages.length;
  p.wait(600);
  p.ids.retry.events.click({isTrusted:false});assert.equal(p.parentMessages.length,before);
  p.ids.retry.events.click({isTrusted:true});assert.equal(p.parentMessages.at(-1).action,"vault-picker-retry");
  assert.ok(p.parentMessages.every(m=>!('token' in m)&&!('itemID' in m)));
});

test("populated picker expands through the extension port even if page resize messages are dropped",()=>{
  const p=picker();
  p.ids.panel.height=59;p.receive({status:"locked"});
  assert.equal(p.messages.at(-1).height,59);
  p.ids.panel.height=292;p.receive({status:"suggestions",suggestions:Array.from({length:6},(_,i)=>({...item,id:`public-${i}`}))});
  assert.equal(p.ids.entries.children.length,6);
  assert.equal(p.messages.at(-1).action,"resize");assert.equal(p.messages.at(-1).height,292);
  const before=p.messages.length;p.disconnect();
  assert.equal(p.messages.length,before); // dead ports are never used for sizing
  assert.ok(p.parentMessages.every(m=>m.action!=="vault-picker-size"));
});

test("one unlock click remains pending until suggestions arrive", () => {
  const f = picker();
  f.receive({status: "locked"});
  f.wait(600);
  f.ids.unlock.events.click({isTrusted: true});
  f.ids.unlock.events.click({isTrusted: true});
  assert.equal(f.messages.filter(m => m.action === "unlock").length, 1);
  assert.equal(f.ids.status.textContent, "Unlocking Vault…");
  f.receive({status: "suggestions", suggestions: [item]});
  assert.equal(f.ids.unlock.hidden, true);
  assert.equal(f.ids.entries.children.length, 1);
  f.wait(600);
  f.ids.entries.children[0].events.click({isTrusted: true});
  assert.equal(f.messages.at(-1).action, "select");
});

test("a click on rows that just appeared is refused until they have settled",()=>{
  const p=picker();p.receive({status:"suggestions",suggestions:[item]});
  p.wait(200);p.ids.entries.children[0].events.click({isTrusted:true});
  assert.ok(!p.messages.some(m=>m.action==="select"));assert.match(p.ids.status.textContent,/covered or just changed/);
  p.receive({status:"locked"});p.wait(200);p.ids.unlock.events.click({isTrusted:true});
  assert.ok(!p.messages.some(m=>m.action==="unlock"));
  p.wait(400);p.ids.unlock.events.click({isTrusted:true});assert.equal(p.messages.at(-1).action,"unlock");
});

test("Chrome occlusion tracking: a covered picker never selects, even when settled",()=>{
  const p=picker({occlusion:true});assert.equal(p.observing,true);
  p.receive({status:"suggestions",suggestions:[item]});
  // A page overlay (pointer-events:none, top layer) makes Chrome report isVisible false.
  p.seen(false);p.wait(2000);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(500);
  assert.ok(!p.messages.some(m=>m.action==="select"));
  // Uncovered, but only just: still refused.
  p.seen(true);p.wait(100);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(500);
  assert.ok(!p.messages.some(m=>m.action==="select"));
  // Partly clipped by the page viewport counts as not visible.
  p.seen(true,0.6);p.seen(true);p.wait(600);
  p.ids.entries.children[0].events.click({isTrusted:true});
  assert.ok(!p.messages.some(m=>m.action==="select"),"decision waits one observer period");
  p.wait(200);assert.equal(p.messages.at(-1).action,"select");
});

test("Chrome occlusion tracking: an overlay reported right after the click cancels it",()=>{
  const p=picker({occlusion:true});p.receive({status:"locked"});
  p.seen(true);p.wait(800);p.ids.unlock.events.click({isTrusted:true});
  p.seen(false);p.wait(200);
  assert.ok(!p.messages.some(m=>m.action==="unlock"));
  p.seen(true);p.wait(800);p.ids.unlock.events.click({isTrusted:true});p.wait(200);
  assert.equal(p.messages.at(-1).action,"unlock");
});

test("Chrome occlusion tracking: new content during the wait drops the pending click",()=>{
  const p=picker({occlusion:true});p.receive({status:"suggestions",suggestions:[item]});
  p.seen(true);p.wait(800);p.ids.entries.children[0].events.click({isTrusted:true});
  p.receive({status:"suggestions",suggestions:[{...item,id:"other"}]});p.wait(200);
  assert.ok(!p.messages.some(m=>m.action==="select"));
});

test("Chrome occlusion tracking: a frame that clips its own rows (late resize) still works",()=>{
  const p=picker({occlusion:true});p.receive({status:"suggestions",suggestions:[item]});
  p.clipFrame(60);p.seen(true,1,60);p.wait(800);
  p.ids.entries.children[0].events.click({isTrusted:true});p.wait(200);
  assert.equal(p.messages.at(-1).action,"select");
});

test("every card row discloses the receiving host and port before selection",()=>{
  const p=picker({occlusion:true});
  p.receive({status:"suggestions",mode:"card",recipient:"pay.example:8443",suggestions:[item,item]});
  p.seen(true);
  for(const row of p.ids.entries.children){
    assert.equal(row.children[1].children.at(-1).textContent,"Fills into pay.example:8443");
    assert.match(row.attributes["aria-label"],/Fills into pay\.example:8443/);
  }
  p.wait(600);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(200);
  assert.equal(p.messages.at(-1).action,"select");
});
test("no card rows with a timer alone or without a disclosed recipient",()=>{
  for(const occlusion of [false,true]){
    const p=picker({occlusion});
    p.receive({status:"suggestions",mode:"card",recipient:occlusion?undefined:"pay.example",suggestions:[item]});
    p.wait(1000);
    assert.equal(p.ids.entries.children.length,0);
    assert.equal(p.messages.some(m=>m.action==="select"),false);
  }
});
