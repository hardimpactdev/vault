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
    style={};
  }
  const ids={status:new Element("div"),unlock:new Element("button"),retry:new Element("button"),entries:new Element("div"),panel:new Element("div"),more:new Element("div")};
  // The layout picker.html describes: 12px panel padding, 45px rows that scroll inside
  // #entries, a 22px hint line and 30px for any status text.
  const {entries,panel,more,status}=ids;more.hidden=true;
  Object.defineProperty(entries,"scrollHeight",{get:()=>Math.max(45*entries.children.length,entries.getBoundingClientRect().height)});
  entries.getBoundingClientRect=()=>({height:Math.min(45*entries.children.length,parseFloat(entries.style.maxHeight ?? "Infinity"))});
  panel.getBoundingClientRect=()=>({height:panel.height ?? 12+entries.getBoundingClientRect().height+(more.hidden?0:22)+(status.textContent?30:0)});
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
    clipFrame(height){scope.innerHeight=height;windowEvents.resize?.();},get observing(){return Boolean(observed);}};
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
  delete p.ids.panel.height;p.receive({status:"suggestions",suggestions:Array.from({length:6},(_,i)=>({...item,id:`public-${i}`}))});
  assert.equal(p.ids.entries.children.length,6);
  assert.equal(p.messages.at(-1).action,"resize");assert.equal(p.messages.at(-1).height,282);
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

const logins=(count,from=0)=>Array.from({length:count},(_,i)=>({...item,id:`public-${from+i}`,name:`Public ${from+i}`}));
const list=(suggestions,extra={})=>({status:"suggestions",mode:"login",suggestions,totalCount:suggestions.length,...extra});
const refine=(suggestions,extra={})=>list(suggestions,{filterUpdate:true,...extra});
const selected=p=>p.messages.filter(m=>m.action==="select").map(m=>m.itemID);

test("a 60px frame asks for the height of every row, then shows them without a cue",()=>{
  const p=picker();p.clipFrame(60);p.receive(list(logins(12)));
  assert.equal(p.messages.at(-1).action,"resize");assert.equal(p.messages.at(-1).height,12+12*45);
  // Only the part of the rows that fits is laid out until the frame has grown.
  assert.ok(parseFloat(p.ids.entries.style.maxHeight)<=60);
  p.clipFrame(552);
  assert.equal(p.messages.at(-1).height,552);assert.equal(p.ids.more.hidden,true);
  assert.equal(p.ids.entries.getBoundingClientRect().height,540);assert.equal(p.ids.status.textContent,"");
});
test("rows beyond the frame show a scroll cue that does not change the requested height",()=>{
  const p=picker();p.clipFrame(300);p.receive(list(logins(12)));
  assert.equal(p.messages.at(-1).height,552);assert.equal(p.ids.more.hidden,false);
  assert.equal(p.ids.more.textContent,"12 logins · scroll to see all");
  assert.equal(p.ids.panel.getBoundingClientRect().height,300);assert.equal(p.ids.status.textContent,"");
  p.clipFrame(552);assert.equal(p.ids.more.hidden,true);
});
test("logins that did not fit in one reply show a count and how to reach them",()=>{
  const p=picker();p.clipFrame(900);p.receive(list(logins(6),{totalCount:55}));
  assert.equal(p.ids.more.hidden,false);assert.equal(p.ids.more.textContent,"Showing 6 of 55 · type a username to narrow");
  assert.equal(p.messages.at(-1).height,12+6*45+22);assert.equal(p.ids.status.textContent,"");
  p.receive(refine(logins(2)));assert.equal(p.ids.more.hidden,true);
  p.receive(refine([]));assert.equal(p.ids.more.hidden,true);assert.equal(p.ids.status.textContent,"No matching login.");
  p.receive({status:"locked"});assert.equal(p.ids.more.hidden,true);
});

test("typing withdraws the rows at once: neither a new nor a pending click selects them",()=>{
  for(const occlusion of [false,true]){
    const p=picker({occlusion});p.receive(list(logins(3)));if(occlusion)p.seen(true);p.wait(800);
    const row=p.ids.entries.children[0];
    if(occlusion){row.events.click({isTrusted:true});p.receive({status:"filtering"});p.wait(300);}
    else p.receive({status:"filtering"});
    row.events.click({isTrusted:true});p.wait(300);
    assert.deepEqual(selected(p),[]);assert.equal(p.ids.entries.children.length,3,"rows do not flicker");
    p.receive(refine(logins(1,2)));p.ids.entries.children[0].events.click({isTrusted:true});p.wait(200);
    assert.deepEqual(selected(p),["public-2"]);
  }
});
test("a settled login list stays clickable while it is refined, also through no match and back",()=>{
  const p=picker({occlusion:true});p.receive(list(logins(3)));p.seen(true);p.wait(800);
  p.receive({status:"filtering"});p.receive(refine([]));assert.equal(p.ids.status.textContent,"No matching login.");
  p.receive({status:"filtering"});p.receive(refine(logins(3)));assert.equal(p.ids.status.textContent,"");
  p.ids.entries.children[1].events.click({isTrusted:true});
  assert.deepEqual(selected(p),[],"still waits one observer period");
  p.wait(180);assert.deepEqual(selected(p),["public-1"]);
});
test("a refinement drops the click made on the rows it replaces",()=>{
  const p=picker({occlusion:true});p.receive(list(logins(3)));p.seen(true);p.wait(800);
  p.ids.entries.children[0].events.click({isTrusted:true});p.receive(refine(logins(1,1)));p.wait(300);
  assert.deepEqual(selected(p),[]);
});
test("a refinement never skips the occlusion checks",()=>{
  const p=picker({occlusion:true});p.receive(list(logins(3)));p.seen(true);p.wait(800);
  p.seen(false);p.receive(refine(logins(2)));p.wait(1000);
  p.ids.entries.children[0].events.click({isTrusted:true});p.wait(300);assert.deepEqual(selected(p),[]);
  p.seen(true);p.wait(300);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(300);assert.deepEqual(selected(p),[]);
  p.wait(300);p.ids.entries.children[0].events.click({isTrusted:true});p.seen(false);p.wait(300);assert.deepEqual(selected(p),[]);
});
test("everything except a settled login refinement waits the full settle time",()=>{
  const settled=list(logins(2));
  const cases={
    "first list":[{status:"locked"},refine(logins(2))],
    "unsettled list":[],
    "after an error":[settled,{status:"error",message:"Public"},refine(logins(2))],
    "after a lock":[settled,{status:"locked"},refine(logins(2))],
    "plain list":[settled,list(logins(2))],
    "code list":[settled,{...refine(logins(2)),mode:"code"}],
    "card list":[settled,{...refine(logins(2)),mode:"card",recipient:"pay.example"}],
  };
  for(const [name,steps] of Object.entries(cases)){
    const p=picker({occlusion:true});p.seen(true);p.wait(2000);
    if(name==="unsettled list"){p.receive(settled);p.wait(300);p.receive(refine(logins(2)));}
    for(const step of steps){p.receive(step);if(step!==steps.at(-1))p.wait(2000);}
    p.wait(300);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(150);
    assert.deepEqual(selected(p),[],name);
    p.wait(100);p.ids.entries.children[0].events.click({isTrusted:true});p.wait(200);
    assert.deepEqual(selected(p),["public-0"],name);
  }
});
test("a row that stays in the list keeps its icon while the user types",()=>{
  const p=picker();p.receive(list(logins(3)));p.wait(600);
  const icon=p.ids.entries.children[1].children[0];
  p.receive(refine(logins(1,1)));assert.equal(p.ids.entries.children[0].children[0],icon);
  p.receive(list(logins(3)));assert.notEqual(p.ids.entries.children[1].children[0],icon);
});

test("the list that follows a withdrawn pick settles in full",()=>{
  const p=picker();p.receive(list(logins(2)));p.wait(800);
  p.ids.entries.children[0].events.click({isTrusted:true});assert.deepEqual(selected(p),["public-0"]);
  p.receive({status:"filtering"});p.receive(refine(logins(2)));p.wait(300);
  p.ids.entries.children[1].events.click({isTrusted:true});assert.deepEqual(selected(p),["public-0"]);
  p.wait(300);p.ids.entries.children[1].events.click({isTrusted:true});assert.deepEqual(selected(p),["public-0","public-1"]);
});

const narrowed=(suggestions,totalCount=5)=>list(suggestions,{totalCount,narrowed:true});
const showAll=p=>p.ids.entries.children.find(el=>el.textContent==="Show all");
const asked=p=>p.messages.filter(m=>m.action==="show-all").length;
test("a narrowed list ends with Show all, with and without matching rows; no other list has it",()=>{
  for(const rows of [logins(1),[]]){
    const p=picker();p.clipFrame(900);p.receive(narrowed(rows));
    assert.equal(p.ids.entries.children.length,rows.length+1);assert.equal(p.ids.entries.children.at(-1),showAll(p));
    assert.equal(p.ids.status.textContent,rows.length?"":"No matching login.");
    assert.equal(p.ids.more.hidden,true,"typing cannot narrow a password list");
    assert.equal(p.messages.at(-1).height,12+45*(rows.length+1)+(rows.length?0:30),"the frame has room for it");
    p.wait(600);showAll(p).events.click({isTrusted:true});showAll(p).events.click({isTrusted:true});
    assert.equal(asked(p),1);assert.deepEqual({...p.messages.at(-1)},{action:"show-all"});
    p.receive(list(logins(5)));assert.equal(showAll(p),undefined);assert.equal(p.ids.entries.children.length,5);
    p.ids.entries.children[4].events.click({isTrusted:true});assert.deepEqual(selected(p),[],"the new rows settle first");
    p.wait(600);p.ids.entries.children[4].events.click({isTrusted:true});assert.deepEqual(selected(p),["public-4"]);
  }
  for(const message of [list(logins(1),{totalCount:5}),list(logins(1),{narrowed:false}),{...narrowed(logins(1)),mode:"code"},{...narrowed([]),narrowed:"true"}]){
    const p=picker();p.receive(message);assert.equal(showAll(p),undefined);
  }
});
test("Show all needs a trusted click on a settled, uncovered picker",()=>{
  let p=picker();p.receive(narrowed([]));p.wait(600);showAll(p).events.click({isTrusted:false});assert.equal(asked(p),0);
  p=picker();p.receive(narrowed([]));p.wait(200);showAll(p).events.click({isTrusted:true});assert.equal(asked(p),0);
  assert.match(p.ids.status.textContent,/covered or just changed/);
  p=picker({occlusion:true});p.receive(narrowed(logins(1)));p.seen(false);p.wait(2000);showAll(p).events.click({isTrusted:true});p.wait(300);assert.equal(asked(p),0,"covered");
  p.seen(true);p.wait(600);showAll(p).events.click({isTrusted:true});p.seen(false);p.wait(300);assert.equal(asked(p),0,"covered right after the click");
  p.seen(true);p.wait(600);const stale=showAll(p);stale.events.click({isTrusted:true});p.receive({status:"locked"});p.wait(300);assert.equal(asked(p),0,"locked meanwhile");
  p.receive(narrowed(logins(1)));p.wait(600);showAll(p).events.click({isTrusted:true});assert.equal(asked(p),0);p.wait(200);assert.equal(asked(p),1);
  p.ids.entries.children[0].events.click({isTrusted:true});p.wait(300);assert.deepEqual(selected(p),[],"the narrowed rows are gone");
});
