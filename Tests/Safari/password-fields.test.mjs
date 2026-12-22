import test from 'node:test';
import assert from 'node:assert/strict';
import '../../ChromeExtension/fields.js';
import {passwordFields} from '../../SafariExtension/password-fields.js';
function fixture(specs) {
  class Form { isConnected=true; method='post'; action='https://example.com/account'; getAttribute(name) {return this[name] ?? null;} }
  class Input {
    constructor(spec){Object.assign(this,{type:'password',name:'',id:'',autocomplete:'',isConnected:true,maxLength:-1,events:[]},spec);this.value=spec.value??'';}
    get value(){return this.stored;} set value(v){this.stored=v;}
    getClientRects(){return this.hidden?[]:[{}];}
    getBoundingClientRect(){return {left:0,top:this.top??0,width:100,height:30};}
    dispatchEvent(e){this.events.push(e.type);this.onEvent?.(e);}
  }
  const form=new Form(),inputs=specs.map(s=>new Input(s));form.elements=inputs;inputs.forEach((el,i)=>{el.form=form;el.top=i*40;});
  Object.assign(globalThis,{HTMLInputElement:Input,HTMLFormElement:Form,location:new URL(form.action),window:new EventTarget(),
    document:{visibilityState:'visible',activeElement:inputs.find(el=>el.type==='password'),elementFromPoint(x,y){return inputs.find(el=>y>=el.top&&y<el.top+30);}},
    getComputedStyle:()=>({visibility:'visible',display:'block',opacity:'1'})});window.top=window;delete globalThis.__vaultPasswordForm;
  return {form,inputs};
}
const run=(op,value=null,options={})=>passwordFields(op,location.href,value,options);
test('generator fills only new and confirmation fields; current password and username stay unchanged',()=>{
  const {inputs}=fixture([{type:'email',value:'public@example.com'}, {autocomplete:'current-password',value:'old-public'},
    {autocomplete:'new-password'}, {autocomplete:'new-password'}]);
  assert.equal(run('inspect-new-password').mode,'new-password');
  assert.equal(run('generate-fill',{password:'public-generated-password'}).filled,true);
  assert.deepEqual(inputs.map(el=>el.value),['public@example.com','old-public','public-generated-password','public-generated-password']);
  assert.deepEqual(inputs[2].events,['input','change']);
  assert.deepEqual(run('capture-password'),{username:'public@example.com',password:'public-generated-password'});
});
test('capture refuses mismatched confirmations, ambiguous usernames and excessive lengths',()=>{
  fixture([{autocomplete:'new-password',value:'one'},{autocomplete:'new-password',value:'two'}]);assert.ok(run('capture-password').error);
  fixture([{type:'email'},{autocomplete:'username',type:'text'},{value:'public'}]);assert.ok(run('capture-password').error);
  fixture([{value:'a'.repeat(4097)}]);assert.ok(run('capture-password').error);
});
test('generation refuses current-password-only forms and incompatible maxlength without truncating',()=>{
  const a=fixture([{autocomplete:'current-password',value:'keep'}]);assert.ok(run('generate-fill',{password:'public-password-long'}).error);assert.equal(a.inputs[0].value,'keep');
  const b=fixture([{autocomplete:'new-password',maxLength:12}]);assert.ok(run('generate-fill',{password:'public-password-long'}).error);assert.equal(b.inputs[0].value,'');
});
test('all password operations reject changed URL, hidden page, iframe, GET and cross-origin form targets',()=>{
  for(const mutate of [f=>f.form.method='get',f=>f.form.action='https://evil.invalid',()=>document.visibilityState='hidden',()=>window.top={}]){
    const f=fixture([{autocomplete:'new-password',value:'public'}]);mutate(f);
    assert.ok(run('capture-password').error);assert.ok(run('generate-fill',{password:'public-generated-password'}).error);
  }
  fixture([{value:'public'}]);assert.ok(passwordFields('capture-password','https://example.com/other').error);
});
test('submitter overrides cannot leak captured passwords to a cross-origin or GET destination',()=>{
  fixture([{value:'public'}]);
  assert.ok(run('capture-password',null,{submitter:{hasAttribute:n=>n==='formaction',formAction:'https://evil.invalid'}}).error);
  assert.ok(run('capture-password',null,{submitter:{hasAttribute:n=>n==='formmethod',formMethod:'get'}}).error);
});
test('generation rechecks form ownership and destination after page event handlers',()=>{
  const f=fixture([{autocomplete:'new-password'}, {autocomplete:'new-password'}]);
  f.inputs[0].onEvent=()=>f.form.action='https://evil.invalid';
  assert.ok(run('generate-fill',{password:'public-generated-password'}).error);
  assert.equal(f.inputs[1].value,'');
});
test('capture finds the account field by id, autocomplete email on text, and nested or prefixed names',()=>{
  for(const spec of [{type:'text',id:'username'},{type:'text',autocomplete:'email'},{type:'text',name:'user[email]'},{type:'text',name:'user_login'},
    {type:'text',name:'loginEmail'},{type:'text',id:'user-name'},{type:'tel',name:'login'}]){
    fixture([{...spec,value:'public@example.com'},{autocomplete:'current-password',value:'public-password'}]);
    assert.deepEqual(run('capture-password'),{username:'public@example.com',password:'public-password'},JSON.stringify(spec));
  }
  // An explicit account field wins over a name match; unrelated text fields are ignored.
  fixture([{type:'text',name:'user_login',value:'nickname'},{type:'email',value:'public@example.com'},{type:'text',name:'company',value:'Public Co'},
    {autocomplete:'current-password',value:'public-password'}]);
  assert.equal(run('capture-password').username,'public@example.com');
  fixture([{type:'text',name:'search',value:'query'},{type:'text',name:'first_name',value:'Public'},{autocomplete:'current-password',value:'public-password'}]);
  assert.equal(run('capture-password').username,'');
});
test('generated passwords dispatch composed events, so shadow-DOM frameworks see them',()=>{
  const f=fixture([{autocomplete:'new-password'}]);const seen=[];f.inputs[0].onEvent=e=>seen.push([e.type,e.bubbles,e.composed]);
  assert.equal(run('generate-fill',{password:'public-generated-password'}).filled,true);
  assert.deepEqual(seen,[['input',true,true],['change',true,true]]);
});

const generated = {password: 'public-generated-password'};
function generationForm({external = false, disabled = false, type = 'submit', attrs = {}} = {}) {
  const {form, inputs} = fixture([{autocomplete: 'new-password'}, {autocomplete: 'new-password'}]);
  const button = {
    form, type, disabled, getAttribute: name => attrs[name] ?? null,
    get formAction() { return new URL(attrs.formaction, location.href).href; }
  };
  form.id = 'signup';
  if (external) attrs.form = form.id;
  form.querySelectorAll = () => external ? [] : [button];
  document.querySelectorAll = () => [button];
  form.elements = type === 'image' ? inputs : [...inputs, button];
  return {form, inputs, button};
}

for (const external of [false, true]) {
  for (const disabled of [false, true]) {
    test(`generation rejects unsafe ${external ? 'external' : 'internal'} ${disabled ? 'disabled' : 'enabled'} submit controls`, () => {
      for (const attrs of [{formaction: 'https://other.invalid/post'}, {formaction: 'http://example.com/post'},
        {formmethod: 'GET'}, {formmethod: 'bogus'}]) {
        const {inputs} = generationForm({external, disabled, attrs});
        assert.ok(run('inspect-new-password').error);
        assert.ok(run('generate-fill', generated).error);
        assert.ok(inputs.every(el => !el.value && !el.events.length));
      }
    });
  }
}

test('generation checks external image submitters missing from form.elements and ignores other forms', () => {
  const {button} = generationForm({external: true, type: 'image', attrs: {formaction: 'https://other.invalid/post'}});
  assert.ok(run('generate-fill', generated).error);
  button.form = {};
  assert.equal(run('generate-fill', generated).filled, true);
});

test('generation rechecks all submitters after inspection and between fields', () => {
  const attrs = {formaction: '/account', formmethod: 'post'};
  const {inputs, button} = generationForm({attrs, external: true, disabled: true});
  assert.equal(run('inspect-new-password').mode, 'new-password');
  attrs.formmethod = 'get';
  assert.ok(run('generate-fill', generated).error);
  assert.ok(inputs.every(el => !el.value));
  attrs.formmethod = 'post';
  inputs[0].onEvent = () => { button.disabled = false; attrs.formaction = 'https://other.invalid/post'; };
  assert.ok(run('generate-fill', generated).error);
  assert.equal(inputs[0].value, generated.password);
  assert.equal(inputs[1].value, '');
});

test('generated passwords are guarded on the first input, on change and after a partial fill', () => {
  for (const attrs of [{formmethod: 'get'}, {formaction: 'https://other.invalid/post'}, {}]) {
    const {inputs, form} = generationForm();
    const listeners = [];
    globalThis.window = {addEventListener(type, fn, capture) { if (type === 'submit' && capture) listeners.push(fn); }};
    window.top = window;
    const submitter = {getAttribute: name => attrs[name] ?? null, formAction: attrs.formaction};
    const submit = () => {
      const event = {target: form, submitter, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }};
      for (const listener of listeners) listener(event);
      return event.defaultPrevented;
    };
    const seen = [];
    inputs[0].onEvent = event => {
      if (!Object.keys(attrs).length) form.action = 'https://other.invalid/post';
      seen.push([event.type, submit()]);
      inputs[1].isConnected = false;
    };
    assert.ok(run('generate-fill', generated).error);
    assert.deepEqual(seen, [['input', true], ['change', true]]);
    assert.equal(submit(), true);
    assert.equal(inputs[1].value, '');
    form.action = location.href;
    delete attrs.formaction;
    delete attrs.formmethod;
    assert.equal(submit(), false);
  }
});

test('interrupted regeneration keeps the previous confirmation protected', () => {
  const {inputs, form} = generationForm();
  const listeners = [];
  globalThis.window = {addEventListener(type, fn, capture) { if (type === 'submit' && capture) listeners.push(fn); }};
  window.top = window;
  assert.equal(run('generate-fill', generated).filled, true);
  inputs[0].onEvent = () => { inputs[1].readOnly = true; };
  assert.ok(run('generate-fill', {password: 'public-next-password'}).error);
  assert.equal(inputs[1].value, generated.password);
  inputs[0].value = '';
  form.method = 'get';
  const event = {target: form, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }};
  for (const listener of listeners) listener(event);
  assert.equal(event.defaultPrevented, true);
});

for (const timing of ['after generation', 'during confirmation']) {
  test('a generated password copied into a new form stays guarded ' + timing, async () => {
    const {inputs, form} = generationForm();
    const listeners = [];
    globalThis.window = {addEventListener(name, fn, capture) { if (name === 'submit' && capture) listeners.push(fn); }};
    window.top = window;
    const replacement = new HTMLFormElement();
    const remount = () => {
      replacement.elements = [new HTMLInputElement({form: replacement, autocomplete: 'new-password', value: inputs[0].value})];
      form.isConnected = false;
      for (const input of inputs) { input.isConnected = false; input.value = ''; }
    };
    if (timing === 'during confirmation') {
      inputs[1].onEvent = event => { if (event.type === 'change') remount(); };
      assert.ok(run('generate-fill', generated).error);
    } else {
      assert.equal(run('generate-fill', generated).filled, true);
      await Promise.resolve();
      remount();
    }
    assert.equal(replacement.elements[0].value, generated.password);
    const blocked = submitter => {
      const event = {target: replacement, submitter, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }};
      for (const listener of listeners) listener(event);
      return event.defaultPrevented;
    };
    assert.equal(blocked(), false);
    assert.equal(blocked({getAttribute: name => name === 'formmethod' ? 'GET' : null}), true);
    replacement.action = 'https://other.invalid/post';
    assert.equal(blocked(), true);
    replacement.action = location.href;
    replacement.method = 'get';
    assert.equal(blocked(), true);
  });
}
