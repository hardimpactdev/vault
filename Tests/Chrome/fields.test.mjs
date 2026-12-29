import test from "node:test";
import assert from "node:assert/strict";
import {pageFields} from "../../ChromeExtension/fields.js";

// Public synthetic values only. The browser integration checks use real DOMs.
function page(specs, href = "https://example.com/login") {
  class Input {
    constructor(values) { Object.assign(this, {type: "text", name: "", id: "", autocomplete: "", maxLength: -1,
      disabled: false, readOnly: false, isConnected: true, events: [], parentElement: null}, values); }
    getClientRects() { return this.hidden ? [] : [{}]; }
    dispatchEvent(event) { this.events.push(event.type); this.onEvent?.(event); }
    set value(value) { this.stored = value; }
    get value() { return this.stored; }
  }
  const form = {action: href, method: "post", querySelectorAll: () => [], contains: el => inputs.includes(el)};
  const inputs = specs.map(s => new Input({form, ...s}));
  globalThis.HTMLInputElement = Input;
  globalThis.document = {querySelectorAll: selector => selector === "select" ? [] : inputs};
  globalThis.location = new URL(href);
  globalThis.window = new EventTarget(); window.top = window;
  globalThis.getComputedStyle = () => ({visibility: "visible", display: "block", opacity: "1"});
  return {inputs, form};
}
const login = {mode: "login", username: "public@example.com", password: "public-fixture"};
test("fills login fields and dispatches framework events without submitting", () => {
  const {inputs} = page([{autocomplete: "username"}, {type: "password", autocomplete: "current-password"}]);
  assert.deepEqual(pageFields("inspect", location.href), {mode: "login"});
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(inputs[0].stored, login.username); assert.equal(inputs[1].stored, login.password);
  assert.deepEqual(inputs[1].events, ["input", "change"]);
});
test("does not fill hidden, readonly or password-change fields", () => {
  const {inputs} = page([{type: "password", hidden: true}, {type: "password", readOnly: true}, {type: "password", autocomplete: "new-password"}]);
  assert.ok(pageFields("login", location.href, login).error);
  assert.ok(inputs.every(el => el.stored === undefined));
});
test("rejects cross-origin action, non-HTTPS, changed URL and iframe", () => {
  const {inputs, form} = page([{type: "password"}]);
  form.action = "https://attacker.invalid/collect";
  assert.ok(pageFields("login", location.href, login).error); assert.equal(inputs[0].stored, undefined);
  form.action = location.href;
  assert.ok(pageFields("login", "https://example.com/previous", login).error);
  window.top = {};
  assert.ok(pageFields("login", location.href, login).error);
  page([{type: "password"}], "http://example.com/login");
  assert.ok(pageFields("login", location.href, login).error);
});
test("does not fill ambiguous password forms", () => {
  const {inputs} = page([{type: "password"}, {type: "password"}]);
  assert.ok(pageFields("login", location.href, login).error);
  assert.ok(inputs.every(el => el.stored === undefined));
});
test("single and segmented OTP fields; refuses expired codes", () => {
  const code = {mode: "code", code: "123456", expiresAt: Date.now() + 30000};
  let state = page([{autocomplete: "one-time-code"}]);
  assert.deepEqual(pageFields("inspect", location.href), {mode: "code"});
  assert.deepEqual(pageFields("code", location.href, code), {filled: true});
  assert.equal(state.inputs[0].stored, "123456");
  state = page(Array.from({length: 6}, (_, i) => ({maxLength: 1, autocomplete: i === 0 ? "one-time-code" : ""})));
  assert.deepEqual(pageFields("code", location.href, code), {filled: true});
  assert.equal(state.inputs.map(el => el.stored).join(""), "123456");
  state = page([{autocomplete: "one-time-code"}]);
  assert.ok(pageFields("code", location.href, {...code, expiresAt: Date.now() - 1}).error);
  assert.equal(state.inputs[0].stored, undefined);
});
test("revalidates fields after website event handlers", () => {
  const {inputs, form} = page([{autocomplete: "username"}, {type: "password"}]);
  inputs[0].onEvent = () => { form.action = "https://attacker.invalid/collect"; };
  assert.ok(pageFields("login", location.href, login).error);
  assert.equal(inputs[1].stored, undefined);
});

test("React function-action sentinel is fillable but arbitrary javascript actions are refused", () => {
  const {inputs, form} = page([{type: "email", autocomplete: "email"}]);
  form.action = "javascript:throw new Error('A React form was unexpectedly submitted. If you called form.submit() manually, consider using form.requestSubmit() instead. If you\\'re trying to use event.stopPropagation() in a submit event handler, consider also calling event.preventDefault().')";
  assert.deepEqual(pageFields("inspect", location.href), {mode: "login"});
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(inputs[0].stored, login.username);
  form.action = "javascript:fetch('https://attacker.invalid')";
  assert.ok(pageFields("inspect", location.href).error);
});


test("React server-rendered password action is allowed only as an exact inert sentinel", () => {
  const {inputs, form} = page([{type: "text", name: "email", readOnly: true}, {type: "password", autocomplete: "current-password"}]);
  const sentinel = "javascript:throw new Error('React form unexpectedly submitted.')";
  form.action = sentinel;
  assert.deepEqual(pageFields("inspect", location.href), {mode: "login"});
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(inputs[0].stored, undefined);
  assert.equal(inputs[1].stored, login.password);
  for (const action of [
    sentinel + ";fetch('https://attacker.invalid')",
    "javascript:fetch('https://attacker.invalid');" + sentinel,
    "javascript:throw new Error('React has blocked a javascript: URL as a security precaution.')",
    "https://attacker.invalid/collect",
  ]) {
    form.action = action;
    assert.ok(pageFields("inspect", location.href).error);
  }
});

test("AuthKit's transparent interactive OTP overlay fills only its canonical code input", async () => {
  const {otpOverlayFixture} = await import("./otp-overlay-fixture.mjs");
  const fixture=otpOverlayFixture(); Object.assign(globalThis,fixture.scope);
  const code={mode:"code",code:"123456",expiresAt:Date.now()+30000};
  assert.deepEqual(pageFields("inspect",location.href),{mode:"code"});
  assert.deepEqual(pageFields("code",location.href,code),{filled:true});
  assert.equal(fixture.overlay.stored,"123456"); assert.ok(fixture.slots.every(el=>el.stored===""));
  assert.deepEqual(fixture.overlay.events,["input","change"]);
});
test("transparent code fields without the visible interactive OTP widget are rejected", async () => {
  const {otpOverlayFixture} = await import("./otp-overlay-fixture.mjs");
  for (const modify of [
    f=>{f.scope.document.hitTarget=null;},
    f=>{f.overlay.tabIndex=-1;},
    f=>{f.overlay.style.pointerEvents="none";},
    f=>{f.slots[0].ariaHidden=null;},
    f=>{f.slots[0].box.x=1000;},
    f=>{f.overlay.autocomplete="off";},
    f=>{f.overlay.hidden=true;},
  ]) {
    const fixture=otpOverlayFixture();modify(fixture);Object.assign(globalThis,fixture.scope);
    assert.ok(pageFields("inspect-code",location.href).error);
    assert.equal(fixture.overlay.stored,"");
  }
});

test("a framework that clears the filled password cannot consume the continuation", () => {
  const {inputs} = page([{type: "password", autocomplete: "current-password"}]);
  inputs[0].onEvent = () => { inputs[0].value = ""; };
  assert.ok(pageFields("login", location.href, login).error);
  assert.equal(inputs[0].value, "");
});

test("numeric OTP rows support six to eight boxes with a multi-digit first maxlength", () => {
  for (const length of [6, 7, 8]) {
    const {inputs} = page(Array.from({length}, (_, i) => ({inputMode: "numeric", maxLength: i ? -1 : length,
      getBoundingClientRect: () => ({x: i * 48, y: 0, width: 40, height: 40})})));
    const group = {querySelectorAll: () => inputs};
    inputs.forEach(el => el.parentElement = group);
    assert.equal(globalThis.__vaultDetectFields().codeTargets.length, length);
    const code = "12345678".slice(0, length);
    assert.deepEqual(pageFields("code", location.href, {mode: "code", code, expiresAt: Date.now() + 30000}), {filled: true});
    assert.equal(inputs.map(el => el.value).join(""), code);
    assert.ok(inputs.every(el => el.events.join(",") === "input,change"));
  }
});

test("unrelated numeric fields and two separate OTP rows are not a single code target", () => {
  let state = page(["day", "month", "year", "country", "area", "phone"].map((name, i) => ({name, inputMode: "numeric", maxLength: 2,
    getBoundingClientRect: () => ({x: i * 48, y: 0, width: 40, height: 40})})));
  const group = {querySelectorAll: () => state.inputs};
  state.inputs.forEach(el => el.parentElement = group);
  assert.equal(globalThis.__vaultDetectFields().codeTargets.length, 0);
  state = page(Array.from({length: 12}, (_, i) => ({inputMode: "numeric", maxLength: i % 6 ? -1 : 6,
    getBoundingClientRect: () => ({x: (i % 6) * 48, y: i < 6 ? 0 : 60, width: 40, height: 40})})));
  for (let i = 0; i < 12; i += 6) {
    const row = state.inputs.slice(i, i + 6), container = {querySelectorAll: () => row};
    row.forEach(el => el.parentElement = container);
  }
  assert.equal(globalThis.__vaultDetectFields().codeTargets.length, 0);
});

const card = {mode: "card", cardholderName: "Public Fixture", number: "4111111111111111", expMonth: "9", expYear: "28", securityCode: "123", brand: "Visa"};
const cardForm = () => page([{tagName: "INPUT", autocomplete: "cc-name"}, {tagName: "INPUT", autocomplete: "cc-number"},
  {tagName: "INPUT", autocomplete: "cc-exp", maxLength: 5}, {tagName: "INPUT", type: "password", autocomplete: "cc-csc"}], "https://example.com/pay");
test("fills a card form from autocomplete tokens without a submission capability", () => {
  const {inputs} = cardForm();
  assert.deepEqual(pageFields("inspect", location.href), {mode: "card"});
  assert.deepEqual(pageFields("card", location.href, card, {submissionToken: "public"}), {filled: true});
  assert.deepEqual(inputs.map(el => el.stored), ["Public Fixture", "4111111111111111", "09/28", "123"]);
  assert.equal(globalThis.__vaultLoginSubmission, undefined);
});
test("card fills refuse login credentials, GET forms and cross-origin actions", () => {
  let state = cardForm();
  assert.ok(pageFields("card", location.href, login).error);
  state.form.getAttribute = name => name === "method" ? "get" : null;
  assert.ok(pageFields("card", location.href, card).error);
  state = cardForm(); state.form.action = "https://attacker.invalid/collect";
  assert.ok(pageFields("card", location.href, card).error);
  assert.ok(state.inputs.every(el => el.stored === undefined));
});

// A form with no method attribute submits as GET unless a script handles it.
function methodless(specs) {
  const state = page(specs);
  const listeners = [];
  const view = {addEventListener: (type, fn, capture) => listeners.push({type, fn, capture}), HTMLInputElement: globalThis.HTMLInputElement, Event, getComputedStyle: globalThis.getComputedStyle};
  const doc = {nodeType: 9, defaultView: view, querySelectorAll: selector => document.querySelectorAll(selector)};
  state.form.getAttribute = () => null;
  state.form.elements = state.inputs;
  for (const el of state.inputs) { el.ownerDocument = doc; el.getRootNode = () => doc; }
  const submit = ({prevented = false, submitter, handler, stop = false, target = state.form} = {}) => {
    const event = {type: "submit", target, submitter, defaultPrevented: prevented, preventDefault() { this.defaultPrevented = true; }};
    for (const {type, fn, capture} of listeners) if (type === "submit" && capture) fn(event);
    handler?.(event);
    if (!stop) for (const {type, fn, capture} of listeners) if (type === "submit" && !capture) fn(event);
    return event;
  };
  return {...state, listeners, submit};
}
test("method-less login form: filled, and repeated GET attempts are stopped, even without bubbling", () => {
  const state = methodless([{autocomplete: "username"}, {type: "password", autocomplete: "current-password"}]);
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(state.inputs[1].stored, login.password);
  const event = state.submit();
  assert.equal(event.defaultPrevented, true);
  assert.equal(state.submit({stop: true}).defaultPrevented, true);
  assert.equal(state.inputs[1].stored, login.password); assert.equal(state.inputs[0].stored, login.username);
});
test("method-less SPA form whose script calls preventDefault keeps working", () => {
  const state = methodless([{autocomplete: "username"}, {type: "password", autocomplete: "current-password"}]);
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  state.submit({prevented: true});
  assert.equal(state.inputs[1].stored, login.password);
  // A submitter that sets POST also keeps the password.
  const post = {getAttribute: name => name === "formmethod" ? "post" : null};
  assert.equal(state.submit({submitter: post}).defaultPrevented, false);
  assert.equal(state.inputs[1].stored, login.password);
  // The user typed a different password: Vault does not touch it.
  state.inputs[1].stored = "typed-by-user";
  assert.equal(state.submit().defaultPrevented, false);
});
test("explicit GET is refused before writing; an invalid method is filled and guarded like a missing one", () => {
  let state = page([{type: "password"}]);
  state.form.getAttribute = name => name === "method" ? " GET " : null;
  assert.ok(pageFields("login", location.href, login).error); assert.equal(state.inputs[0].stored, undefined);
  state = page([{type: "password"}]);
  state.form.getAttribute = name => name === "method" ? "POST" : null;
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  state = page([{type: "password"}]);
  state.form.getAttribute = () => null;
  state.form.querySelectorAll = () => [{type: "submit", form: state.form, disabled: false, getAttribute: name => name === "formmethod" ? "get" : null}];
  assert.ok(pageFields("login", location.href, login).error); assert.equal(state.inputs[0].stored, undefined);
  // method="fetch" means GET: filled, then stopped at submission.
  state = methodless([{type: "password", autocomplete: "current-password"}]);
  state.form.getAttribute = name => name === "method" ? "fetch" : null;
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(state.submit().defaultPrevented, true); assert.equal(state.inputs[0].stored, login.password);
  // A submitter with an invalid formmethod also submits as GET.
  state = methodless([{type: "password", autocomplete: "current-password"}]);
  state.form.getAttribute = name => name === "method" ? "post" : null;
  assert.deepEqual(pageFields("login", location.href, login), {filled: true});
  assert.equal(state.submit().defaultPrevented, false);
  assert.equal(state.submit({submitter: {getAttribute: name => name === "formmethod" ? "bogus" : null}}).defaultPrevented, true);
  assert.equal(state.inputs[0].stored, login.password);
});
test("method-less card form: GET is blocked even after reformatting", () => {
  const state = methodless([{tagName: "INPUT", autocomplete: "cc-name"}, {tagName: "INPUT", autocomplete: "cc-number"},
    {tagName: "INPUT", autocomplete: "cc-exp", placeholder: "MM/YY"}, {tagName: "INPUT", autocomplete: "cc-csc"}]);
  assert.deepEqual(pageFields("card", location.href, card), {filled: true});
  state.inputs[1].stored = "4111 1111 1111 1111"; // reformatted by the site
  assert.equal(state.submit({prevented: true}).defaultPrevented, true);
  assert.equal(state.inputs[1].stored, "4111 1111 1111 1111");
  assert.equal(state.submit().defaultPrevented, true);
  assert.equal(state.submit({stop: true}).defaultPrevented, true);
});
test("card fill skips fields the user cannot see and refuses a hidden number field", () => {
  const box = (left, top, width, height) => () => ({left, top, width, height, right: left + width, bottom: top + height});
  let state = cardForm();
  globalThis.innerWidth = 1000; globalThis.innerHeight = 800; globalThis.scrollX = 0; globalThis.scrollY = 0;
  for (const el of state.inputs) el.getBoundingClientRect = box(10, 10, 200, 30);
  state.inputs[3].getBoundingClientRect = box(-9999, 10, 200, 30); // off-screen security code
  state.inputs[0].getBoundingClientRect = box(10, 10, 1, 1); // 1px cardholder name
  assert.deepEqual(pageFields("card", location.href, card), {filled: true});
  assert.deepEqual(state.inputs.map(el => el.stored), [undefined, "4111111111111111", "09/28", undefined]);
  state = cardForm();
  for (const el of state.inputs) el.getBoundingClientRect = box(10, 10, 200, 30);
  state.inputs[1].getBoundingClientRect = box(10, 5000, 200, 30); // below the whole page
  assert.ok(pageFields("card", location.href, card).error);
  assert.ok(state.inputs.every(el => el.stored === undefined));
  // A field below the fold of a long page is still filled.
  state = cardForm();
  globalThis.document.documentElement = {scrollWidth: 1000, scrollHeight: 3000};
  for (const el of state.inputs) { el.getBoundingClientRect = box(10, 1500, 200, 30); el.ownerDocument = globalThis.document; }
  assert.deepEqual(pageFields("card", location.href, card), {filled: true});
  delete globalThis.innerWidth; delete globalThis.innerHeight;
});

// Review Low: class names describe styling, not the field (security-review/61).
test("styling class names do not make a text field a verification-code field", () => {
  const classed = name => ({getAttribute: attribute => attribute === "class" ? name : null});
  for (const name of ["bg-token-surface-primary", "form-code", "user-row login-box", "password-hint"]) {
    const {inputs} = page([{autocomplete: "username"}, {type: "password", autocomplete: "current-password"}, classed(name)]);
    const detection = globalThis.__vaultDetectFields();
    assert.equal(detection.codeFields.length, 0, name);
    assert.deepEqual(pageFields("login", location.href, login), {filled: true}, name);
    assert.equal(inputs[1].stored, login.password, name);
    assert.equal(inputs[2].stored, undefined, name);
  }
  for (const name of ["otp-input", "totp", "mfa-code", "field-2fa"]) {
    page([classed(name)]);
    assert.equal(globalThis.__vaultDetectFields().codeFields.length, 1, name);
  }
});

// Review Low: card fill edge cases (security-review/61).
test("a combined MM / YY expiry with maxlength 5 gets the trimmed separator", () => {
  const {inputs} = page([{autocomplete: "cc-number"}, {autocomplete: "cc-exp", placeholder: "MM / YY", maxLength: 5}], "https://example.com/pay");
  assert.deepEqual(pageFields("card", location.href, card), {filled: true});
  assert.equal(inputs[1].stored, "09/28");
  const wide = page([{autocomplete: "cc-number"}, {autocomplete: "cc-exp", placeholder: "MM / YY", maxLength: 7}], "https://example.com/pay");
  pageFields("card", location.href, card);
  assert.equal(wide.inputs[1].stored, "09 / 28");
  const narrow = page([{autocomplete: "cc-number"}, {autocomplete: "cc-exp", placeholder: "MM / YY", maxLength: 4}], "https://example.com/pay");
  pageFields("card", location.href, card);
  assert.equal(narrow.inputs[1].stored, "0928");
});
test("a one-word cardholder fills the given name and leaves the family name empty", () => {
  const {inputs} = page([{autocomplete: "cc-given-name"}, {autocomplete: "cc-family-name"}, {autocomplete: "cc-number"}], "https://example.com/pay");
  assert.deepEqual(pageFields("card", location.href, {...card, cardholderName: "Fixture"}), {filled: true});
  assert.deepEqual(inputs.map(el => el.stored), ["Fixture", undefined, card.number]);
});
test("a month outside 1 to 12 is never filled", () => {
  for (const expMonth of ["13", "0", "99"]) {
    const {inputs} = page([{autocomplete: "cc-number"}, {autocomplete: "cc-exp-month"}, {autocomplete: "cc-exp", maxLength: 5}, {autocomplete: "cc-exp-year"}], "https://example.com/pay");
    assert.deepEqual(pageFields("card", location.href, {...card, expMonth}), {filled: true}, expMonth);
    assert.deepEqual(inputs.map(el => el.stored), [card.number, undefined, undefined, "2028"], expMonth);
  }
});
test("two security-code or expiry targets refuse the card fill", () => {
  for (const role of ["cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"]) {
    const {inputs} = page([{autocomplete: "cc-number"}, {autocomplete: role}, {autocomplete: role}], "https://example.com/pay");
    assert.match(pageFields("card", location.href, card).error ?? "", /more than one/, role);
    assert.ok(inputs.every(el => el.stored === undefined), role);
  }
});

const otp = () => ({mode: "code", code: "123456", expiresAt: Date.now() + 30000});
const splitCode = () => Array.from({length: 6}, (_, i) => ({maxLength: 1, autocomplete: i ? "" : "one-time-code"}));
const submitControl = (form, attrs, disabled = false) => ({
  type: "submit", form, disabled, getAttribute: name => attrs[name] ?? null,
  get formAction() { return new URL(attrs.formaction, location.href).href; }
});

for (const [label, fields, credential] of [
  ["login", [{autocomplete: "username"}, {type: "password"}], () => login],
  ["single code", [{autocomplete: "one-time-code"}], otp],
  ["split code", splitCode(), otp],
  ["card", [{autocomplete: "cc-number"}], () => card]
]) {
  test(label + " cancels synchronous GET in capture on input and change", () => {
    for (const method of [null, "invalid"]) {
      const state = methodless(fields);
      state.form.getAttribute = key => key === "method" ? method : null;
      const secret = state.inputs.at(-1), attempts = [];
      const value = credential();
      if (value.mode === "login") state.inputs[0].onEvent = () => assert.ok(state.listeners.some(l => l.capture));
      secret.onEvent = event => {
        assert.ok(secret.value);
        state.submit({stop: true, handler(submit) {
          attempts.push([event.type, submit.defaultPrevented]);
          assert.ok(secret.value, "the site's submit handler can read the field");
          submit.preventDefault();
        }});
      };
      assert.equal(pageFields(value.mode, location.href, value).filled, true);
      assert.deepEqual(attempts, [["input", true], ["change", true]]);
    }
  });

  test(label + " refuses disabled submitters before writing any field", () => {
    for (const attrs of [{formaction: "https://other.invalid/post"}, {formmethod: "gEt"}, {formmethod: "invalid"}]) {
      const {form, inputs} = page(fields);
      const button = submitControl(form, attrs, true);
      form.elements = [...inputs, button]; // External submitter, outside the form subtree.
      const value = credential();
      assert.ok(pageFields("inspect-" + value.mode, location.href).error);
      assert.ok(pageFields(value.mode, location.href, value).error);
      assert.ok(inputs.every(el => !el.value && !el.events.length));
    }
  });
}

test("a replacement password on a new form is guarded before the first event", () => {
  const state = methodless([{autocomplete: "username"}, {type: "password"}]);
  const [user, old] = state.inputs;
  let protectedAtInput = false;
  user.onEvent = event => {
    if (event.type !== "input") return;
    old.isConnected = false;
    const replacement = new HTMLInputElement({...old, isConnected: true, events: []});
    state.inputs[1] = replacement;
    state.form.elements = [user];
    replacement.form = {...state.form, elements: [replacement]};
    replacement.onEvent = e => {
      if (e.type === "input") protectedAtInput = state.submit({target: replacement.form, stop: true}).defaultPrevented;
    };
  };
  assert.equal(pageFields("login", location.href, login).filled, true);
  assert.equal(protectedAtInput, true);
  assert.equal(old.value, undefined);
});

test("interrupted OTP fill leaves the first digit guarded after the next field disappears", () => {
  const state = methodless(splitCode());
  state.inputs[0].onEvent = () => { state.inputs[1].isConnected = false; };
  assert.ok(pageFields("code", location.href, otp()).error);
  assert.equal(state.inputs[0].value, "1");
  assert.ok(state.inputs.slice(1).every(el => !el.value));
  assert.equal(state.submit({stop: true}).defaultPrevented, true);
});

test("split code preflight checks even an unlabelled box belonging to another form", () => {
  const state = methodless(splitCode());
  state.inputs[3].form = {...state.form, getAttribute: name => name === "method" ? "get" : null};
  assert.ok(pageFields("code", location.href, otp()).error);
  assert.ok(state.inputs.every(el => !el.value));
});

test("no listener means no secret, including on an initially safe POST", () => {
  for (const method of ["post", null]) {
    const {inputs, form} = page([{autocomplete: "username"}, {type: "password"}]);
    globalThis.window = {};
    window.top = window;
    form.method = method;
    assert.ok(pageFields("login", location.href, login).error);
    assert.ok(inputs.every(el => !el.value));
  }
});

test("live submitter and form policy is checked in capture and again after page handlers", () => {
  const state = methodless([{type: "password"}]);
  const {form} = state;
  form.getAttribute = key => key === "method" ? "post" : null;
  assert.equal(pageFields("login", location.href, login).filled, true);
  const post = {formaction: "/session", formmethod: "post"};
  assert.equal(state.submit({submitter: submitControl(form, post)}).defaultPrevented, false);
  for (const action of ["https://other.invalid/submit", "http://example.com/session", "javascript:void(0)"]) {
    form.action = action;
    assert.equal(state.submit({stop: true}).defaultPrevented, true);
    assert.equal(state.submit({submitter: submitControl(form, post)}).defaultPrevented, false);
    form.action = location.href;
    const attrs = {...post, formaction: action};
    assert.equal(state.submit({submitter: submitControl(form, attrs), stop: true}).defaultPrevented, true);
    assert.equal(state.submit({handler() { form.action = action; }}).defaultPrevented, true);
    form.action = location.href;
  }
  assert.equal(state.submit({submitter: submitControl(form, {formmethod: "get"}), stop: true}).defaultPrevented, true);
  assert.equal(state.submit({handler() { form.getAttribute = () => "get"; }}).defaultPrevented, true);
  assert.equal(state.submit({target: {...form, elements: []}}).defaultPrevented, false);
});

test("React sentinels do not exempt submitter overrides from preflight or submit checks", () => {
  const state = methodless([{type: "password"}]);
  state.form.action = "javascript:throw new Error('React form unexpectedly submitted.')";
  const button = submitControl(state.form, {formaction: "https://other.invalid/session"});
  state.form.querySelectorAll = () => [button];
  assert.ok(pageFields("login", location.href, login).error);
  state.form.querySelectorAll = () => [];
  assert.equal(pageFields("login", location.href, login).filled, true);
  assert.equal(state.submit().defaultPrevented, false);
  assert.equal(state.submit({submitter: button}).defaultPrevented, true);
});

test("a framework clone carrying a password stays guarded during and after input", () => {
  const state = methodless([{type: "password"}]);
  const original = state.inputs[0];
  let blocked;
  original.onEvent = event => {
    if (event.type !== "input") return;
    state.inputs[0] = new HTMLInputElement({...original, events: []});
    original.isConnected = false;
    blocked = state.submit({stop: true}).defaultPrevented;
  };
  const delivery = pageFields("login", location.href, login);
  assert.equal(delivery.filled, true);
  assert.equal(delivery.transitioned, true);
  assert.equal(delivery.canSubmit, false);
  assert.equal(blocked, true);
  assert.equal(state.submit().defaultPrevented, true);
  assert.deepEqual(state.inputs[0].events, []);
});

function remount(state, index, form = state.form) {
  const original = state.inputs[index];
  const copy = new HTMLInputElement({...original, form, events: [], onEvent: null});
  original.isConnected = false;
  original.value = "";
  state.inputs[index] = copy;
  return copy;
}

test("the first username event cannot submit a copy of an already matching password", () => {
  const state = methodless([{autocomplete: "username"}, {type: "password", stored: login.password}]);
  let blocked;
  state.inputs[0].onEvent = event => {
    if (event.type !== "input") return;
    remount(state, 1);
    blocked = state.submit({stop: true}).defaultPrevented;
  };
  assert.equal(pageFields("login", location.href, login).filled, true);
  assert.equal(blocked, true);
});

for (const [label, field, credential] of [
  ["password", {type: "password"}, login],
  ["OTP", {autocomplete: "one-time-code"}, otp()],
  ["card number", {autocomplete: "cc-number"}, card]
]) {
  test(label + " remains guarded across deferred input and whole-form replacements", async () => {
    const state = methodless([field]);
    state.form.getAttribute = name => name === "method" ? "post" : null;
    assert.equal(pageFields(credential.mode, location.href, credential).filled, true);
    await Promise.resolve();
    const copy = remount(state, 0);
    if (credential === card) copy.value = "4111 1111 1111 1111";
    assert.equal(state.submit({stop: true}).defaultPrevented, false);
    const get = submitControl(state.form, {formmethod: "get"});
    assert.equal(state.submit({submitter: get, stop: true}).defaultPrevented, true);
    await new Promise(resolve => setTimeout(resolve, 0));
    const form = {...state.form, elements: []};
    state.form.elements = [];
    form.elements.push(remount(state, 0, form));
    const blocked = submitter => state.submit({target: form, submitter, stop: true}).defaultPrevented;
    assert.equal(blocked(), false);
    for (const attrs of [{formmethod: "invalid"}, {formmethod: "get"},
      {formaction: "https://other.invalid/post"}, {formaction: "http://example.com/post"}]) {
      assert.equal(blocked(submitControl(form, attrs)), true);
    }
    form.action = "https://other.invalid/post";
    assert.equal(blocked(), true);
    form.action = location.href;
    form.getAttribute = () => null;
    assert.equal(blocked(), true);
    assert.equal(state.submit({target: {...form, elements: [{value: "public search"}]}}).defaultPrevented, false);
    form.elements[0].value = "";
    assert.equal(blocked(), false);
  });
}

for (const type of ["input", "change"]) {
  test("a later card " + type + " can replace the number and interrupt the fill", () => {
    const state = methodless([{autocomplete: "cc-number"}, {autocomplete: "cc-name"}, {autocomplete: "cc-csc"}]);
    let blocked;
    state.inputs[1].onEvent = event => {
      if (event.type !== type) return;
      const copy = remount(state, 0);
      copy.value = "4111-1111-1111-1111";
      state.inputs[1].value = "";
      state.inputs[2].isConnected = false;
      blocked = state.submit({stop: true}).defaultPrevented;
    };
    assert.ok(pageFields("card", location.href, card).error);
    assert.equal(blocked, true);
    assert.equal(state.submit({stop: true}).defaultPrevented, true);
    assert.ok(!state.inputs[2].value);
    const unrelated = {...state.form, elements: [{value: card.securityCode}]};
    assert.equal(state.submit({target: unrelated}).defaultPrevented, false, "unwritten fields are not tracked");
  });
}

test("a partial split OTP survives a later field replacing the form and clearing the originals", () => {
  const state = methodless(splitCode());
  const form = {...state.form, elements: []};
  state.inputs[1].onEvent = event => {
    if (event.type !== "change") return;
    state.form.elements = [];
    form.elements.push(remount(state, 0, form));
    state.inputs[1].value = "";
    state.inputs[2].isConnected = false;
  };
  assert.ok(pageFields("code", location.href, otp()).error);
  assert.equal(form.elements[0].value, "1");
  assert.equal(state.submit({target: form, stop: true}).defaultPrevented, true);
  const hidden = {...form, elements: [{type: "hidden", value: form.elements[0].value}]};
  assert.equal(state.submit({target: hidden, stop: true}).defaultPrevented, true);
  const search = {...form, elements: [{type: "search", value: "1"}]};
  assert.equal(state.submit({target: search}).defaultPrevented, false);
});

test("a split OTP is still protected when a widget combines its digits in a hidden input", () => {
  const state = methodless(splitCode());
  assert.equal(pageFields("code", location.href, otp()).filled, true);
  const quantity = {...state.form, elements: [new HTMLInputElement({type: "number", name: "quantity", stored: "1"})]};
  assert.equal(state.submit({target: quantity}).defaultPrevented, false);
  const target = {...state.form, elements: [{type: "hidden", value: state.inputs.map(el => el.value).join("")}]};
  assert.equal(state.submit({target, stop: true}).defaultPrevented, true);
});

test("a formatted card already present is guarded before the first cardholder event", () => {
  const state = methodless([{autocomplete: "cc-name"}, {autocomplete: "cc-number", stored: "4111 1111 1111 1111"}]);
  const attempts = [];
  state.inputs[0].onEvent = () => {
    const copy = {...state.form, elements: [{value: card.number}]};
    attempts.push(state.submit({target: copy, stop: true}).defaultPrevented);
  };
  assert.equal(pageFields("card", location.href, card).filled, true);
  assert.deepEqual(attempts, [true, true]);
  assert.equal(state.inputs[1].stored, "4111 1111 1111 1111");
});

test("repeated fills reuse listeners and keep an earlier remounted value protected", () => {
  const state = methodless([{type: "password"}]);
  for (let i = 0; i < 128; i++) {
    state.inputs[0].value = "";
    assert.equal(pageFields("login", location.href, {...login, password: "public-" + i}).filled, true);
  }
  assert.equal(state.listeners.length, 2);
  for (const value of ["public-0", "public-127"]) {
    assert.equal(state.submit({target: {...state.form, elements: [{value}]}, stop: true}).defaultPrevented, true);
  }
});

// The open inline picker, as inline.js exposes it: the anchor only for its own token.
function anchored(el, token = "picker-token") {
  globalThis.__vaultInline = {loginAnchor: expected => expected === token ? el : null};
}
const pick = {replaceUsernameToken: "picker-token"};
test("an explicit pick replaces the partial text of the username field it was made for", () => {
  try {
    for (const specs of [[{type: "email", autocomplete: "username"}], [{type: "email", autocomplete: "username"}, {type: "password", autocomplete: "current-password"}]]) {
      const {inputs} = page(specs); inputs[0].stored = "publ"; anchored(inputs[0]);
      assert.deepEqual(pageFields("login", location.href, login, pick), {filled: true});
      assert.equal(inputs[0].stored, login.username); assert.deepEqual(inputs[0].events, ["input", "change"]);
      if (inputs[1]) assert.equal(inputs[1].stored, login.password);
    }
  } finally { delete globalThis.__vaultInline; }
});
test("no other fill replaces text", () => {
  const typed = [{type: "email", autocomplete: "username", stored: "publ"}, {type: "password", autocomplete: "current-password", stored: ""}];
  const refused = (specs, options, anchor = inputs => inputs[0], credential = login, operation = "login") => {
    const {inputs} = page(specs), before = inputs.map(el => el.stored);
    anchored(anchor(inputs));
    try { assert.match(pageFields(operation, location.href, credential, options).error, /already contains text|different account|changed/); }
    finally { delete globalThis.__vaultInline; }
    assert.deepEqual(inputs.map(el => el.stored), before);
  };
  refused(typed, {}); refused(typed, undefined);
  refused(typed, {replaceUsernameToken: "other"});
  refused(typed, {...pick, automaticPassword: true});
  // The automatic check ignores case, so this is the right account; its text still stays.
  const same = page([{...typed[0], stored: "PUBLIC@example.com"}, typed[1]]).inputs; anchored(same[0]);
  try { assert.equal(pageFields("login", location.href, login, {...pick, automaticPassword: true}).filled, true); } finally { delete globalThis.__vaultInline; }
  assert.deepEqual([same[0].stored, same[0].events, same[1].stored], ["PUBLIC@example.com", [], login.password]);
  refused(typed, pick, inputs => inputs[1]); refused(typed, pick, () => ({})); refused(typed, pick, () => null);
  // The username may be replaced; a password the user typed may not, and nothing is written.
  refused([typed[0], {...typed[1], stored: "typed-secret"}], pick);
  refused([{...typed[1], stored: "typed-secret"}], pick);
  refused([{autocomplete: "one-time-code", maxLength: 6, stored: "12"}], pick, inputs => inputs[0], {mode: "code", code: "123456", expiresAt: Date.now() + 30000}, "code");
  // Without an inline script there is no anchor.
  const {inputs} = page(typed); assert.ok(pageFields("login", location.href, login, pick).error); assert.equal(inputs[0].stored, "publ");
});

const phoneCode = {type: "text", name: "user[phone_code]", autocomplete: "one-time-code", inputMode: "numeric", maxLength: 6, labels: [{textContent: "Phone code"}]};
test("a login pick never replaces a declared one-time code", () => {
  try {
    for (const extra of [{}, {type: "email", name: "user_email", labels: [{textContent: "Email or username"}]}]) for (const others of [[], [{type: "password", autocomplete: "current-password", stored: ""}]]) {
      const {inputs} = page([{...phoneCode, ...extra, stored: "246810"}, ...others]); anchored(inputs[0]);
      assert.equal(globalThis.__vaultDetectFields().classify(inputs[0]), "code");
      pageFields("login", location.href, login, pick);
      assert.equal(inputs[0].stored, "246810"); assert.deepEqual(inputs[0].events, []);
      assert.equal(globalThis.__vaultFillPlan.keepsText(inputs[0], login.username, {replaceTarget: inputs[0], detection: globalThis.__vaultDetectFields()}), true);
    }
    const {inputs} = page([{...phoneCode, stored: ""}]);
    assert.deepEqual(pageFields("code", location.href, {mode: "code", code: "123456", expiresAt: Date.now() + 30000}), {filled: true});
    assert.equal(inputs[0].stored, "123456");
  } finally { delete globalThis.__vaultInline; }
});
test("an obsolete pick writes nothing, not even into an emptied field", () => {
  try {
    for (const stored of ["", "newer"]) {
      const {inputs} = page([{type: "email", autocomplete: "username", stored}, {type: "password", autocomplete: "current-password", stored: ""}]);
      globalThis.__vaultInline = {loginAnchor: () => inputs[0], editedSince: (token, edit) => token !== "picker-token" || edit !== 2};
      assert.deepEqual(pageFields("login", location.href, login, {...pick, pickedEdit: 1}), {superseded: true});
      assert.deepEqual(inputs.map(el => [el.stored, el.events]), [[stored, []], ["", []]]);
      assert.deepEqual(pageFields("login", location.href, login, {...pick, pickedEdit: 2}), {filled: true});
    }
  } finally { delete globalThis.__vaultInline; }
});

test("an automatic password works from inputs alone, without a document body", () => {
  const password = {type: "password", autocomplete: "current-password", stored: ""};
  for (const [account, filled] of [[{type: "hidden", name: "identifier", stored: "PUBLIC@example.com"}, true], [{type: "email", name: "identifier", hidden: true, stored: login.username}, true],
    [{type: "text", name: "identifier", readOnly: true, stored: login.username}, true], [{type: "hidden", name: "identifier", stored: "other@example.com"}, false], [{type: "hidden", name: "csrf", stored: login.username}, false]]) {
    const {inputs} = page([account, password]); assert.equal(document.body, undefined);
    assert.equal(pageFields("login", location.href, login, {automaticPassword: true}).filled === true, filled, JSON.stringify(account));
    assert.equal(inputs[1].stored, filled ? login.password : ""); assert.equal(inputs[0].stored, account.stored);
  }
});
