let messageListener;
function report(event){ const host=document.querySelector('[popover]'); const box=host?.getBoundingClientRect(); webkit.messageHandlers.probe.postMessage({event,focus:document.activeElement?.tagName,viewport:{w:visualViewport.width,h:visualViewport.height,x:visualViewport.offsetLeft,y:visualViewport.offsetTop},inner:{w:innerWidth,h:innerHeight},host:box?{rect:box.toJSON(),left:host.style.left,top:host.style.top,hits:[[box.left+2,box.top+2],[box.right-2,box.bottom-2],[box.left+box.width/2,box.top+box.height/2]].map(([x,y])=>document.elementFromPoint(x,y)===host)}:null}); }
globalThis.chrome={runtime:{id:'probe',getManifest:()=>({version:'probe'}),getURL:()=>"data:text/html,<body style='margin:0;background:white'><button>Unlock Vault</button>",onMessage:{addListener:f=>messageListener=f,removeListener(){}},async sendMessage(m){report(m.action);return m.action==='open-inline'?{token:'probe'}:{};}}};
new MutationObserver(()=>{if(document.querySelector('[popover]'))report('mutation')}).observe(document.documentElement,{childList:true,subtree:true,attributes:true});
for(const e of ['focusin','focusout'])document.addEventListener(e,()=>report(e),true);
visualViewport.addEventListener('resize',()=>report('viewport-resize'));
visualViewport.addEventListener('scroll',()=>report('viewport-scroll'));
setInterval(()=>messageListener?.({action:'verify-inline',token:'probe'},{},r=>{if(document.querySelector('[popover]')){report('verify-'+r.visible);if(!r.visible)messageListener({action:'dismiss-inline',token:'probe'});}}),2500);
