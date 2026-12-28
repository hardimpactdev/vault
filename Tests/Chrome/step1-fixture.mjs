// A small login page for step-1 username capture: inputs, buttons and one form, with the
// browser's event order. A trusted click or Enter runs Vault's capture listeners, then the
// page's handlers, then the default action: the default button's click, then submit.
import fs from "node:fs";
import vm from "node:vm";
const read = name => fs.readFileSync(new URL(`../../ChromeExtension/${name}`, import.meta.url), "utf8");
const source = ["detector.js", "form-policy.js", "inline.js"].map(read).join("\n");

export function step1Page({action = "https://example.com/session", method = "post", target = "", formless = false,
  button = {}, email = {}, url = "https://example.com/login", navigationAPI = true, shadow = false} = {}) {
  const requests = [], listeners = {}, navigationListeners = {}, page = {click: [], keydown: [], submit: [], input: []};
  let mutation, clock = 1_000_000, reachable = true;
  const timers = new Map(); let timerID = 0;
  const location = new URL(url);
  class Element {
    constructor(tagName, values = {}) {
      this.attributes = {}; this.disabled = false; this.isConnected = true; this.box = [{}];
      this.style = {visibility: "visible", display: "block", opacity: "1"};
      Object.assign(this, {tagName, name: "", id: "", type: "", autocomplete: "", form: null}, values);
    }
    getAttribute(name) { return this.attributes[name] ?? null; }
    hasAttribute(name) { return name in this.attributes; }
    getClientRects() { return this.box; }
    getRootNode() { return root; }
    get parentElement() { return this === body ? null : this.parent ?? body; }
    matches(selector) {
      return selector.split(",").some(part => part === this.tagName.toLowerCase() ||
        part === `input[type=${this.type}]` && this.tagName === "INPUT" || part === `[role=${this.attributes.role}]`);
    }
    querySelectorAll(selector) { return elements.filter(el => el.isConnected && (this === body || el.parent === this) && (selector === "*" || el.matches(selector))); }
  }
  class HTMLFormElement extends Element {
    get elements() { return elements.filter(el => el.form === this); }
  }
  class HTMLInputElement extends Element {
    constructor(tagName, values) { super(tagName); Object.assign(this, {value: "", valid: true}, values); }
    checkValidity() { return this.valid; }
  }
  const body = new Element("BODY");
  const form = new HTMLFormElement("FORM", {action, target});
  if (method !== null) form.attributes.method = method;
  const owner = formless ? {} : {form, parent: form};
  const field = new HTMLInputElement("INPUT", {type: "email", name: "identifier", autocomplete: "username", ...owner, ...email});
  const next = new Element("BUTTON", {type: "submit", textContent: "Next", value: "", ...owner, ...button});
  const elements = [...(formless ? [] : [form]), field, next];
  const document = {nodeType: 9, visibilityState: "visible", documentElement: new Element("HTML"), activeElement: null,
    addEventListener() {}, removeEventListener() {}, querySelectorAll: selector => body.querySelectorAll(selector)};
  // An open shadow root around the form: a submit inside it never reaches the window.
  const root = shadow ? {nodeType: 11, listeners: {}, addEventListener(name, fn) { this.listeners[name] = fn; }, removeEventListener(name) { delete this.listeners[name]; }} : document;
  for (const el of [body, ...elements]) el.ownerDocument = document;
  class ClockDate extends Date { static now() { return clock; } }
  const window = {};
  window.top = window;
  const scope = {window, document, location, URL, TextEncoder, Date: ClockDate, HTMLFormElement, HTMLInputElement, crypto: globalThis.crypto,
    getComputedStyle: el => el.style ?? body.style, innerWidth: 800, innerHeight: 600,
    setTimeout(fn, ms = 0) { timers.set(++timerID, {fn, at: clock + ms}); return timerID; }, clearTimeout: id => timers.delete(id),
    setInterval: () => 0, clearInterval() {},
    MutationObserver: class { constructor(fn) { mutation = fn; } observe() {} disconnect() {} },
    addEventListener(name, fn) { listeners[name] = fn; }, removeEventListener(name) { delete listeners[name]; },
    ...(navigationAPI ? {navigation: {addEventListener(name, fn) { navigationListeners[name] = fn; }, removeEventListener(name) { delete navigationListeners[name]; }}} : {}),
    chrome: {runtime: {id: "test", getManifest: () => ({version: "fixture"}), getURL: path => `chrome-extension://test/${path}`,
      async sendMessage(message) { if (!reachable) throw new Error("gone"); requests.push(message); return {}; }, onMessage: {addListener() {}, removeListener() {}}}}};
  vm.createContext(scope); vm.runInContext(source, scope);

  function dispatch(name, path, values = {}) {
    const event = {isTrusted: true, type: name, target: path[0], defaultPrevented: false, composedPath: () => path,
      preventDefault() { this.defaultPrevented = true; }, ...values};
    if (name === "submit" && shadow) root.listeners.submit?.(event); else listeners[name]?.(event);
    // Microtasks, such as mutation callbacks, run between a trusted event's listeners.
    for (const handler of page[name]) { handler(event); mutation(); }
    return event;
  }
  const self = {
    now: () => clock, form, field, next, scope, location, document, page, elements, Element, HTMLInputElement, listeners, requests, root,
    add(tag, values) { const el = new (tag === "INPUT" ? HTMLInputElement : Element)(tag, {textContent: "", value: "", ownerDocument: document, ...values}); elements.push(el); return el; },
    type(value, isTrusted = true, el = field) { el.value = value; dispatch("input", [el], {isTrusted}); },
    submit(submitter = null, isTrusted = true) { return dispatch("submit", [form], {submitter, isTrusted}); },
    // A click, then the default action of a submit button.
    click(el = next, values = {}) {
      const event = dispatch("click", [el], values);
      if (event.isTrusted && !event.defaultPrevented && ["submit", "image"].includes(el.type) && el.form && !el.disabled) self.submit(el);
      return event;
    },
    // Enter, then implicit submission through the form's default button.
    enter(values = {}, el = field) {
      const event = dispatch("keydown", [el], {key: "Enter", isComposing: false, ...values});
      const button = elements.find(other => other.type === "submit" && other.form === el.form);
      if (event.isTrusted && !event.defaultPrevented && !event.isComposing && el.form && button) self.click(button);
      return event;
    },
    route(path) { location.href = new URL(path, location.href).href; },
    navigate(values) { navigationListeners.navigate?.({isTrusted: true, navigationType: "push", ...values, destination: {sameDocument: false, url: location.href, ...values?.destination}}); },
    entryChange() { navigationListeners.currententrychange?.({}); },
    mutate() { mutation(); }, pagehide() { listeners.pagehide({}); }, dispose() { scope.__vaultInline.dispose(); },
    // The page's handlers have run: only the tasks that are due now.
    flush() { self.wait(0); },
    wait(ms) { clock += ms; for (const [id, timer] of [...timers]) if (timer.at <= clock) { timers.delete(id); timer.fn(); } },
    showPassword(values = {}) { return self.add("INPUT", {type: "password", name: "password", autocomplete: "current-password", ...values}); },
    recorded: () => requests.filter(r => r.action === "remember-step1-username").map(r => r.username)
  };
  return self;
}
