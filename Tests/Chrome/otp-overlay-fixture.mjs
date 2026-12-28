// Public fixture reproduces AuthKit's inspected structure, not account contents.
export function otpOverlayFixture() {
  class Input {
    constructor(values) {Object.assign(this, {type:"text",name:"",id:"",autocomplete:"off",maxLength:-1,tabIndex:-1,
      disabled:false,readOnly:false,isConnected:true,stored:"",events:[],style:{display:"block",visibility:"visible",opacity:"1",pointerEvents:"none"}},values);}
    getClientRects(){return this.hidden?[]:[this.box];}
    getBoundingClientRect(){return this.box;}
    getAttribute(name){return name==="aria-hidden"?this.ariaHidden??null:null;}
    dispatchEvent(event){this.events.push(event.type);}
    set value(value){this.stored=value;}
    get value(){return this.stored;}
  }
  const form={action:"https://example.com/mfa/verification",contains:el=>inputs.includes(el)};
  // DOMRect has both names for its origin.
  const at=(x,y,width,height)=>({x,y,left:x,top:y,width,height});
  const slots=Array.from({length:6},(_,i)=>new Input({form,ariaHidden:"true",box:at(11+i*60,31,48,46)}));
  const overlay=new Input({form,autocomplete:"one-time-code",maxLength:6,name:"code",tabIndex:0,box:at(10,30,360,48),
    style:{display:"block",visibility:"visible",opacity:"0",pointerEvents:"auto"}});
  const inputs=[...slots,overlay];
  const parent={querySelectorAll:()=>inputs,getBoundingClientRect:()=>({left:0,top:0,right:1000,bottom:800,width:1000,height:800}),style:{borderLeftWidth:"0",boxShadow:"none",backgroundColor:"transparent"}};inputs.forEach(i=>i.parentElement=parent);
  const frames=[], hosts=[], listeners=new Map();
  const document={visibilityState:"visible",activeElement:overlay,hitTarget:overlay,querySelectorAll:()=>inputs,elementFromPoint(){return this.hitTarget;},
    addEventListener(name,fn){listeners.set(name,fn);},removeEventListener(name){listeners.delete(name);},
    createElement(tag){
      const el={tag,style:{setProperty(key,value){this[key]=value;}},isConnected:true,setAttribute(){},
        showPopover(){this.open=true;},matches(){return this.open;},
        attachShadow(options){this.shadowMode=options.mode;return {append(frame){frame.host=el;if(frame.tag==="iframe")frames.push(frame);}};},
        remove(){this.removed=true;this.isConnected=false;for(const frame of frames.filter(f=>f.host===this)){frame.removed=true;frame.isConnected=false;}},
        getBoundingClientRect(){if(tag==="span")return {left:0,top:0,width:0,height:0};const left=parseFloat(this.style.left),top=parseFloat(this.style.top),width=parseFloat(this.style.width),height=parseFloat(this.style.height);return {left,top,width,height,right:left+width,bottom:top+height};}};
      return el;
    },documentElement:{append(host){hosts.push(host);}}};
  const window=new EventTarget();window.top=window;
  const scope={document,window,location:new URL(form.action),HTMLInputElement:Input,getComputedStyle:el=>el.style,Event,
    innerWidth:1000,innerHeight:800};
  return {scope,slots,overlay,form,inputs,frames,hosts,listeners};
}
