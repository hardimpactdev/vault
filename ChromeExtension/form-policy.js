// Shared by fill, automatic submission and both browsers' password capture.
// Resolve the live form owner and submitter each time, including after events.
globalThis.__vaultFormPolicy = (() => {
  // React's function-action forms use a throwing javascript: sentinel, not a
  // network destination. Never evaluate its script. requestSubmit dispatches
  // the ordinary form event, allowing React to handle its own server action.
  const reactAction = "javascript:throw new Error('A React form was unexpectedly submitted. If you called form.submit() manually, consider using form.requestSubmit() instead. If you\\'re trying to use event.stopPropagation() in a submit event handler, consider also calling event.preventDefault().')";
  const reactServerAction = "javascript:throw new Error('React form unexpectedly submitted.')";
  const isReactAction = action => action === reactAction || action === reactServerAction;
  const safeAction = action => {
    // Only a string is a destination. A shadowed form.action would be an element.
    if (typeof action !== "string") return false;
    if (isReactAction(action)) return true;
    try {
      const target = new URL(action, location.href);
      return target.protocol === "https:" && target.origin === location.origin && !target.username && !target.password;
    }
    catch { return false; }
  };
  // Missing and invalid methods both default to GET.
  const declaredMethod = value => {
    const method = String(value).toLowerCase();
    return method === "post" || method === "dialog" ? method : "get";
  };
  // A form's named controls shadow its properties and methods: <input name="action">
  // makes form.action that input, and name="elements", "getAttribute", "querySelectorAll",
  // "contains", "parentElement", "ownerDocument" or "addEventListener" do the same.
  // Read through the prototypes instead, as detector.js does for form.hidden.
  // Test doubles that are not DOM elements fall back to plain property reads.
  function formRealm(node) {
    if (!node) return globalThis;
    const getDoc = Object.getOwnPropertyDescriptor(globalThis.Node?.prototype ?? {}, "ownerDocument")?.get;
    let doc;
    if (getDoc) { try { doc = getDoc.call(node); } catch {} }
    if (doc === undefined && !(globalThis.Node && node instanceof globalThis.Node)) doc = node.ownerDocument;
    return doc?.defaultView ?? globalThis;
  }
  function formProperty(form, name) {
    if (!form) return undefined;
    const realm = formRealm(form);
    const proto = realm.HTMLFormElement?.prototype;
    const get = proto && Object.getOwnPropertyDescriptor(proto, name)?.get;
    if (get) {
      try { return get.call(form); }
      catch { if (realm.HTMLFormElement && form instanceof realm.HTMLFormElement) return undefined; }
    }
    return form[name];
  }
  function formAttribute(form, name) {
    if (!form) return null;
    const realm = formRealm(form);
    const getAttribute = realm.Element?.prototype.getAttribute;
    if (getAttribute) {
      try { return getAttribute.call(form, name); }
      catch { if (realm.Element && form instanceof realm.Element) return null; }
    }
    if (typeof form.getAttribute === "function") return form.getAttribute(name);
    return form[name] ?? null;
  }
  function listen(target, type, fn, capture) {
    if (!target) return false;
    const realm = formRealm(target);
    if (realm.EventTarget && target instanceof realm.EventTarget && realm.EventTarget.prototype.addEventListener) {
      realm.EventTarget.prototype.addEventListener.call(target, type, fn, capture);
    } else if (typeof target.addEventListener === "function") {
      target.addEventListener(type, fn, capture);
    } else return false;
    return true;
  }
  function unlisten(target, type, fn, capture) {
    if (!target) return;
    const realm = formRealm(target);
    if (realm.EventTarget && target instanceof realm.EventTarget && realm.EventTarget.prototype.removeEventListener) {
      realm.EventTarget.prototype.removeEventListener.call(target, type, fn, capture);
    } else if (typeof target.removeEventListener === "function") {
      target.removeEventListener(type, fn, capture);
    }
  }
  function queryAll(scope, selector) {
    if (!scope) return [];
    const realm = formRealm(scope);
    if (realm.Element && scope instanceof realm.Element && realm.Element.prototype.querySelectorAll) {
      return [...realm.Element.prototype.querySelectorAll.call(scope, selector)];
    }
    return typeof scope.querySelectorAll === "function" ? [...scope.querySelectorAll(selector)] : [];
  }
  function destination(form, button) {
    const action = button?.hasAttribute?.("formaction") || button?.getAttribute?.("formaction") != null
      ? button.formAction : form ? formProperty(form, "action") : location.href;
    const override = button?.getAttribute?.("formmethod") ?? (button?.hasAttribute?.("formmethod") ? button.formMethod : null);
    const raw = override ?? formAttribute(form, "method");
    const method = declaredMethod(raw);
    const explicitGet = method === "get" && (override != null || String(raw).trim().toLowerCase() === "get");
    // Script-handled forms often omit the method. Allow filling those, but
    // guard the default GET. An invalid submitter override is always refused.
    const canFill = safeAction(action) && !explicitGet;
    const canPost = canFill && (method === "post" || isReactAction(action));
    return {action, raw, method, canFill, canPost};
  }

  function safeSubmission(form, submitter) {
    const {canFill, canPost, method} = destination(form, submitter);
    return canPost || (canFill && method === "dialog");
  }

  // form.elements includes disabled and external controls, but omits image
  // inputs. Search the form's tree for those too, even when focus is elsewhere.
  const buttonSelector = "button,input[type=submit],input[type=image],[role=button]";
  const controls = scope => queryAll(scope, buttonSelector);
  function formControls(form, field) {
    const {Node} = formRealm(form);
    const root = Node && form instanceof Node && Node.prototype.getRootNode
      ? Node.prototype.getRootNode.call(form) : field?.getRootNode?.() ?? field?.ownerDocument ?? document;
    const buttons = new Set([...controls(form), ...controls(root)]);
    for (const el of formProperty(form, "elements") ?? []) {
      if (["submit", "image"].includes(el.type)) buttons.add(el);
    }
    return [...buttons].filter(button => button.form === form);
  }

  // How clearly a button submits a login step. 0 for hidden buttons and for decoys: account
  // recovery, sign-up, other sign-in methods and links to another page.
  function submitScore(button, visible, pageURL) {
    if (!visible(button, true) || button.getAttribute("aria-hidden") === "true") return 0;
    const label = `${button.textContent ?? ""} ${button.value ?? ""} ${button.getAttribute("aria-label") ?? ""}`.toLowerCase();
    if (/forgot|sign\s*up|register|create\s+account|use\s+another|another\s+method|\bsso\b|single.sign.on|social|(?:sign\s*in|log\s*in|continue)\s+with(?!\s+e?mail\b)/.test(label)) return 0;
    if (button.hasAttribute?.("href")) {
      try {
        const destination = new URL(button.getAttribute("href"), pageURL), page = new URL(pageURL);
        if (destination.origin !== page.origin || destination.pathname !== page.pathname || destination.search !== page.search) return 0;
      }
      catch { return 0; }
    }
    return (["submit", "image"].includes(button.type) ? 20 : 0) +
      (/\b(sign\s*in|log\s*in|continue|next|verify|submit|inloggen|anmelden)\b/.test(label) ? 10 : 0);
  }

  function preflight(form, field, {requirePost = false, submitter} = {}) {
    const allowed = button => {
      const {canFill, canPost} = destination(form, button);
      return requirePost ? canPost : canFill;
    };
    if (!allowed(null)) return false;
    if (submitter) return allowed(submitter);
    return formControls(form, field).every(button => !["submit", "image"].includes(button.type) || allowed(button));
  }

  function connectedForm(form) {
    if (!(form instanceof HTMLFormElement)) return false;
    const connected = Object.getOwnPropertyDescriptor(globalThis.Node?.prototype ?? {}, "isConnected")?.get;
    return (connected ? connected.call(form) : form.isConnected) === true;
  }

  function formInputs(form) {
    const {HTMLInputElement} = formRealm(form);
    return [...formProperty(form, "elements")].filter(el => el instanceof HTMLInputElement && el.form === form);
  }

  const allowedAction = el => !el.form || preflight(el.form, el);
  return {formProperty, connectedForm, formInputs, formControls, controls, queryAll, listen, unlisten,
    destination, submitScore, safeSubmission, preflight, allowedAction};
})();
