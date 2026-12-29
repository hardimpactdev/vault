globalThis.chrome ??= globalThis.browser;
globalThis.__vaultSafariDocument ??= crypto.randomUUID();
globalThis.__vaultDetectFields = function detectFields(root = document) {
  const attr = (el, name) => el.getAttribute?.(name) ?? "";
  const style = el => (el.ownerDocument?.defaultView ?? globalThis).getComputedStyle(el);
  const tokens = value => String(value ?? "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/[_-]/g, " ");
  const unrelatedCode = text => /\b(date|day|month|year|birth|phone|telephone|country|area|zip|postal|postcode|coupon|promo|search)\b/.test(text);
  // The page's own statement that a field takes a one-time code. Browsers can drop a token
  // list they consider invalid from the property, so read the attribute as well.
  const explicitCode = el => `${el.autocomplete ?? ""} ${attr(el, "autocomplete") ?? ""}`.toLowerCase().split(/\s+/).includes("one-time-code");
  function otpOverlay(el) {
    if (!explicitCode(el)) return false;
    if (!["text", "tel", "number"].includes(el.type) || el.maxLength < 6 || el.maxLength > 8 || el.tabIndex < 0 ||
        attr(el, "aria-hidden") === "true" || style(el).pointerEvents === "none") return false;
    const box = el.getBoundingClientRect(), doc = el.ownerDocument ?? document;
    if (box.width < 100 || box.height < 20 || doc.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) !== el) return false;
    const slots = [...(el.parentElement?.querySelectorAll("input") ?? [])].filter(slot => {
      if (slot === el || slot.type !== "text" || slot.form !== el.form || slot.tabIndex !== -1 ||
          attr(slot, "aria-hidden") !== "true" || !slot.getClientRects().length) return false;
      const css = style(slot), rect = slot.getBoundingClientRect();
      return css.visibility === "visible" && css.display !== "none" && Number(css.opacity) > 0 && css.pointerEvents === "none" &&
        rect.width > 0 && rect.height > 0 && rect.x >= box.x - 2 && rect.y >= box.y - 2 &&
        rect.x + rect.width <= box.x + box.width + 2 && rect.y + rect.height <= box.y + box.height + 2;
    });
    return slots.length === el.maxLength;
  }
  const hiddenAttribute = node => { try { return Element.prototype.hasAttribute.call(node, "hidden"); } catch { return false; } };
  const nodeParent = node => {
    if (!node) return null;
    const getParent = Object.getOwnPropertyDescriptor(globalThis.Node?.prototype ?? {}, "parentElement")?.get;
    if (getParent) {
      try {
        const p = getParent.call(node);
        if (p) return p;
        return globalThis.Node.prototype.getRootNode?.call(node)?.host ?? null;
      } catch {}
    }
    return node.parentElement ?? node.getRootNode?.().host ?? null;
  };
  const queryAll = (scope, selector) => {
    if (!scope) return [];
    const q = globalThis.Element?.prototype?.querySelectorAll;
    if (q) { try { return [...q.call(scope, selector)]; } catch {} }
    return typeof scope.querySelectorAll === "function" ? [...scope.querySelectorAll(selector)] : [];
  };
  const nodeContains = (scope, el) => {
    if (!scope) return false;
    const c = globalThis.Node?.prototype?.contains;
    if (c) { try { return c.call(scope, el); } catch {} }
    return typeof scope.contains === "function" ? scope.contains(el) : false;
  };
  function visible(el, account = false) {
    if (!el?.getClientRects || (!account && (el.disabled || el.readOnly)) || el.type === "hidden" ||
        attr(el, "aria-hidden") === "true") return false;
    return rendered(el);
  }
  // On screen, also when aria-hidden: people still see that text.
  function rendered(el) {
    if (!el?.getClientRects?.().length) return false;
    const css = style(el);
    if (css.visibility !== "visible" || css.display === "none" || (Number(css.opacity) === 0 && !otpOverlay(el))) return false;
    for (let node = nodeParent(el); node; node = nodeParent(node)) {
      const parent = style(node);
      // Read the attribute, not node.hidden: a form's named controls shadow its properties
      // (Stripe's card form holds <input name="hidden">, so form.hidden is that input).
      if (hiddenAttribute(node) || parent.display === "none" || parent.visibility === "hidden" || Number(parent.opacity) === 0) return false;
    }
    const frame = el.ownerDocument?.defaultView?.frameElement;
    return !frame || visible(frame, true);
  }
  function labelText(el) {
    const scope = el.getRootNode?.() ?? el.ownerDocument ?? document;
    const labelled = attr(el, "aria-labelledby").split(/\s+/).map(id => scope.getElementById?.(id)?.textContent ?? "");
    const group = el.closest?.("fieldset,[role=group]");
    return tokens([...Array.from(el.labels ?? [], label => label.textContent), ...labelled,
      attr(el, "aria-label"), el.placeholder, group?.querySelector?.("legend")?.textContent, group?.getAttribute("aria-label")].join(" "));
  }
  function autocompleteScore(el, score) {
    const values = String(el.autocomplete ?? "").toLowerCase().split(/\s+/);
    if (explicitCode(el)) score.code += 20;
    if (values.includes("current-password")) score.password += 20;
    if (values.includes("new-password")) score.newPassword += 25;
    if (values.some(value => ["username", "email"].includes(value))) score.username += 20;
  }
  function typeScore(el, score) {
    if (el.type === "password") score.password += 10;
    if (el.type === "email") score.username += 8;
  }
  function textScore(text, score, weight) {
    if (/\b(e ?mail|user ?name|user|login|benutzer|gebruikersnaam)\b/.test(text)) score.username += weight;
    if (/\b(password|passwort|wachtwoord|mot de passe|contrase[nñ]a)\b/.test(text)) score.password += weight;
    if (/\b(otp|totp|code|token|2fa|verification|verificatie|best[aä]tigung|authenticator)\b/.test(text)) score.code += weight;
    if (/\b(new|confirm|repeat|nieuw|neues)\b/.test(text) && score.password) score.newPassword += weight + 8;
    if (unrelatedCode(text)) score.code -= 20;
  }
  // Payment card roles. Autocomplete tokens and explicit card names are enough on their own.
  // Generic month, year, expiry or security-code fields count only beside a card number field.
  const cardTypes = ["text", "tel", "number", "password", "search", ""];
  function cardHint(el) {
    const values = String(el.autocomplete ?? "").toLowerCase().split(/\s+/);
    for (const role of ["cc-number", "cc-name", "cc-given-name", "cc-family-name", "cc-exp-month", "cc-exp-year", "cc-exp", "cc-csc", "cc-type"]) {
      if (values.includes(role)) return {role, strong: true};
    }
    if (el.tagName === "INPUT" ? !cardTypes.includes(el.type) : el.tagName !== "SELECT") return null;
    const own = tokens(`${el.name} ${el.id}`), label = labelText(el), text = `${own} ${label}`;
    const placeholder = String(el.placeholder ?? "");
    // A select's first option often names it ("MM", "Year") when no label does.
    const prompt = el.tagName === "SELECT" ? String(el.options?.[0]?.textContent ?? "").trim().toLowerCase() : "";
    if (/\b(gift|coupon|promo|voucher|loyalty|member(ship)?|library|bonus|discount|identity|id ?card|sim|insurance|health|passport|national|citizen|student|transit)\b/.test(text)) return null;
    const expiry = /\b(exp|expiry|expires|expiration|exp ?date|expdate|expiry ?date|expirydate|expiration ?date|expirationdate|valid|vervaldatum|verloopt|ablauf|ablaufdatum|g[uü]ltig|validit[ée])\b/.test(text);
    if (/\b(cc|card) ?(exp(iry|iration)? ?)?(month|mm)\b|\bexp(iry|iration)? ?(month|mm)\b/.test(own)) return {role: "cc-exp-month", strong: true};
    if (/\b(cc|card) ?(exp(iry|iration)? ?)?(year|yy|yyyy)\b|\bexp(iry|iration)? ?(year|yy|yyyy)\b/.test(own)) return {role: "cc-exp-year", strong: true};
    if (/\b(cc ?exp(iry|iration)?( ?date)?|card ?exp(iry|iration)?( ?date)?)\b/.test(own)) return {role: "cc-exp", strong: true};
    if (/\b(card ?holder( ?name)?|name ?on ?(the )?card|cc ?name|card ?name|naam op (de )?kaart|kaarthouder|karteninhaber|titulaire)\b/.test(text)) return {role: "cc-name", strong: true};
    if (/\b(card ?(number|no|num|nr)|cc ?(number|num|no)|ccnum|cardnum(ber)?|credit ?card ?(number|no|num)?|kaartnummer|kartennummer|num[ée]ro de (la )?carte)\b/.test(text) && !expiry &&
        !/\b(cvc2?|cvv2?|csc|security|holder|name)\b/.test(text) ||
        /^\s*(\d{4}|[•*x]{4})([\s-](\d{4}|[•*x]{4})){3}\s*$/i.test(placeholder)) return {role: "cc-number", strong: true};
    if (/\b(cvc2?|cvv2?|csc|cvn)\b/.test(text)) return {role: "cc-csc", strong: true};
    if (/\b(card ?(type|brand)|cc ?type)\b/.test(text)) return {role: "cc-type", strong: true};
    if ((/\b(month|maand|monat|mois)\b|^\s*mm\s*$/i.test(`${text} ${placeholder}`.trim()) || /^(mm|month)$/.test(prompt)) && !/\b(year|birth)\b/.test(text)) return {role: "cc-exp-month", strong: false};
    if ((/\b(year|jaar|jahr|ann[ée]e)\b|^\s*yy(yy)?\s*$/i.test(`${text} ${placeholder}`.trim()) || /^(yy|yyyy|year)$/.test(prompt)) && !/\bbirth\b/.test(text)) return {role: "cc-exp-year", strong: false};
    if (expiry || /\bmm\s*[\/\-.]?\s*yy(yy)?\b/i.test(placeholder)) return {role: "cc-exp", strong: false};
    // "cid" is also a common customer or campaign id, so it needs a card number beside it.
    if (/\b(security ?code|securitycode|verification ?(code|number)|card ?code|cardcode|cid|beveiligingscode|pr[uü]fnummer|code de s[ée]curit[ée])\b/.test(text)) return {role: "cc-csc", strong: false};
    return null;
  }
  function cardScope(el) {
    if (el.form) return el.form;
    const group = el.closest?.("fieldset,[role=group]");
    if (group) return group;
    let scope = el.parentElement;
    for (let depth = 0; scope?.parentElement && depth < 4; depth++) scope = scope.parentElement;
    return scope ?? el.getRootNode?.() ?? el.ownerDocument;
  }
  function cardRole(el) {
    if (!visible(el)) return null;
    const hint = cardHint(el);
    if (!hint) return null;
    if (hint.strong) return hint.role;
    // A weak hint needs a card number in the same form or section.
    const scope = cardScope(el);
    const others = queryAll(scope, "input");
    return others.some(other => other !== el && cardHint(other)?.role === "cc-number" && visible(other)) ? hint.role : null;
  }
  const numeric = el => ["numeric", "decimal"].includes(el.inputMode) || el.type === "number" || /\\d|\[0-9\]/.test(el.pattern ?? "");
  function splitCodeGroup(marker, account = false) {
    if (!["text", "tel", "number"].includes(marker.type) || !visible(marker, account)) return null;
    const boundary = marker.closest?.("fieldset,[role=group]") ?? marker.form;
    for (let container = nodeParent(marker); container; container = nodeParent(container)) {
      const all = queryAll(container, "input");
      const group = all.filter(el => visible(el, account) && ["text", "tel", "number"].includes(el.type));
      if (group.length > 8) return null;
      if (group.length >= 6 && group.includes(marker) && !group.some(el =>
        unrelatedCode(tokens(`${el.name} ${el.id} ${labelText(el)}`)))) {
        const canonical = [...all, ...queryAll(nodeParent(container), "input")].some(el => !visible(el, true) && String(el.autocomplete ?? "").toLowerCase().split(/\s+/).includes("one-time-code"));
        const boxes = group.map(el => el.getBoundingClientRect?.());
        if (canonical) return group;
        if (group.every(numeric) && boxes.every(box => box?.width > 0 && box.height > 0)) {
          const width = Math.min(...boxes.map(box => box.width)), height = Math.min(...boxes.map(box => box.height));
          const row = [...boxes].sort((a, b) => a.x - b.x);
          if (boxes.every(box => box.width <= width * 1.5 && box.height <= height * 1.5 &&
              Math.abs(box.y - row[0].y) <= height / 3) && row.every((box, i) => !i ||
              (box.x >= row[i - 1].x + row[i - 1].width - 2 && box.x - row[i - 1].x - row[i - 1].width <= width * 1.5))) return group;
        }
      }
      if (container === boundary) break;
    }
    return null;
  }
  function shapeScore(el, score) {
    if (numeric(el)) score.code += 3;
    if (el.maxLength >= 6 && el.maxLength <= 8) score.code += 3;
    if (el.maxLength === 1 && numeric(el)) score.code += 2;
  }
  function classify(el, account = false) {
    if (cardRole(el)) return "card";
    if (!visible(el, account) || !["text", "email", "tel", "number", "password", ""].includes(el.type)) return null;
    const score = {username: 0, password: 0, newPassword: 0, code: 0};
    autocompleteScore(el, score); typeScore(el, score);
    textScore(tokens(`${el.name} ${el.id}`), score, 7);
    // Class names describe styling ("bg-token-surface", "form-code", "user-row"), not the
    // field. Only explicit one-time-code words in a class count.
    if (/\b(otp|totp|2fa|mfa)\b/.test(tokens(attr(el, "class")))) score.code += 7;
    textScore(labelText(el), score, 6); shapeScore(el, score);
    if (score.newPassword >= 8) return "new-password";
    // Names and labels are hints ("user[phone_code]"). They never turn a declared code into
    // a username, whose text is searched for and may be replaced.
    if (explicitCode(el)) return "code";
    if (el.type === "password") return score.code >= 20 ? "code" : "password";
    if (score.password >= 20 && score.password > score.code) return "password";
    return score.code >= 6 && score.code > score.username ? "code" : score.username >= 6 ? "username" : splitCodeGroup(el, account) ? "code" : null;
  }
  // Safari's explicit save and generation flows require unambiguous fields
  // on one form. Only an explicit new/confirmation field can receive a secret.
  function passwordForm(inputs) {
    const passwords = inputs.filter(el => el.type === "password");
    const fresh = passwords.filter(el => el.autocomplete === "new-password" || /(?:^|[_-])(new|confirm|repeat)(?:[_-]|$)/i.test(`${el.name} ${el.id}`));
    // Never infer that the current password is a new password.
    const targets = fresh.filter(el => el.autocomplete !== "current-password");
    // Account field: autocomplete username/email or type email first; otherwise a name or
    // id such as "username", "user[email]", "user_login", "loginEmail" or "userName".
    const accountTypes = ["text", "email", "tel", ""];
    const words = value => String(value ?? "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const strong = el => el.type === "email" || words(el.autocomplete).some(token => token === "username" || token === "email");
    const named = el => [el.name, el.id].some(value => {
      const parts = words(value);
      return parts.length > 0 && parts.length <= 3 && !parts.some(part => /^(pass|password|pwd|code|otp|search|first|last|phone|company|confirm|repeat|new)$/.test(part)) &&
        (parts.some(part => ["username", "email", "mail", "login", "userid"].includes(part)) || parts.join(" ") === "user" || parts.join(" ") === "user name" ||
         parts.join(" ") === "e mail" || parts.join(" ") === "user id");
    });
    const accounts = inputs.filter(el => accountTypes.includes(el.type) && !String(el.autocomplete ?? "").includes("password"));
    const preferred = accounts.filter(strong);
    const usernames = preferred.length ? preferred : accounts.filter(named);
    return {passwords, targets, usernames};
  }
  function codeBox(el) {
    return el.maxLength === 1 || el.autocomplete === "one-time-code" || !!splitCodeGroup(el);
  }
  const unrelatedField = el => el.type === "search" || unrelatedCode(tokens(`${el.name} ${el.id}`));
  if (root === "helpers") return {classify, visible, cardRole, passwordForm, codeBox, unrelatedField, nodeParent, nodeContains};
  const roots = [], allInputs = [], allSelects = [], seen = new Set();
  function collect(scope) {
    if (seen.has(scope)) return;
    seen.add(scope); roots.push(scope);
    allInputs.push(...scope.querySelectorAll("input"));
    allSelects.push(...scope.querySelectorAll("select"));
    for (const el of scope.querySelectorAll("*")) {
      if (el.shadowRoot) collect(el.shadowRoot);
      if (el.tagName !== "IFRAME" || !visible(el, true)) continue;
      try {
        const doc = el.contentDocument;
        if (doc && (el.contentWindow.location.origin === location.origin || ["about:blank", "about:srcdoc"].includes(doc.URL))) collect(doc);
      } catch {}
    }
  }
  collect(root);
  const inputs = allInputs.filter(el => visible(el));
  const passwords = inputs.filter(el => classify(el) === "password");
  const usernames = inputs.filter(el => classify(el) === "username");
  const codeFields = inputs.filter(el => classify(el) === "code");
  let codeTargets = [];
  const splitGroups = [];
  for (const field of codeFields) {
    const group = splitCodeGroup(field);
    if (group && !splitGroups.some(old => old[0] === group[0])) splitGroups.push(group);
  }
  if (splitGroups.length === 1 && codeFields.every(el => splitGroups[0].includes(el))) codeTargets = splitGroups[0];
  else if (!splitGroups.length && codeFields.length === 1 && codeFields[0].maxLength !== 1) codeTargets = codeFields;
  else {
    const groups = [];
    for (const marker of codeFields.filter(el => el.maxLength === 1)) {
      const container = marker.closest?.("fieldset,[role=group]") ?? marker.form ?? marker.parentElement;
      const group = inputs.filter(el => el.maxLength === 1 && ["text", "tel", "number"].includes(el.type) && nodeContains(container, el));
      if (group.length >= 6 && group.length <= 8 && group.includes(marker) && !groups.some(old => old[0] === group[0])) groups.push(group);
    }
    if (groups.length === 1 && codeFields.every(el => groups[0].includes(el))) codeTargets = groups[0];
  }
  // Card fields grouped by form or fieldset. Outside both, by section: the nearest
  // section, article, aside, dialog or form/region role that holds a card number. A card
  // number in no such element owns its largest ancestor that holds no other card number,
  // and a field joins the one number section around it. A field in no section, or in
  // several, stays alone. Only a group with a card number can be filled.
  const cardFields = [...inputs, ...allSelects.filter(el => visible(el))].filter(el => cardRole(el));
  const numbers = cardFields.filter(el => cardRole(el) === "cc-number");
  const sectioning = "section,article,aside,dialog,[role=form],[role=region],[role=dialog]";
  function numberedSection(el) {
    for (let section = el.closest?.(sectioning); section; section = section.parentElement?.closest?.(sectioning)) {
      if (numbers.some(number => section.contains(number))) return section;
    }
    return null;
  }
  const declared = el => el.form ?? el.closest?.("fieldset,[role=group]") ?? numberedSection(el);
  const sections = new Map();
  for (const number of numbers) {
    if (declared(number)) continue;
    let section = number.parentElement ?? number.getRootNode?.() ?? number.ownerDocument;
    while (section?.parentElement && !numbers.some(other => other !== number && section.parentElement.contains(other))) section = section.parentElement;
    sections.set(number, section);
  }
  function cardSection(el) {
    if (declared(el)) return declared(el);
    if (sections.has(el)) return sections.get(el);
    const around = [...new Set([...sections.values()].filter(section => section?.contains?.(el)))];
    return around.length === 1 ? around[0] : el;
  }
  const cardGroups = [];
  for (const el of cardFields) {
    const scope = cardSection(el);
    let group = cardGroups.find(old => old.scope === scope);
    if (!group) cardGroups.push(group = {scope, fields: []});
    group.fields.push(el);
  }
  const cardForms = cardGroups.filter(group => group.fields.some(el => cardRole(el) === "cc-number")).map(group => group.fields);
  return {roots, allInputs, inputs, passwords, usernames, codeFields, codeTargets, cardFields, cardForms, classify, visible, rendered, cardRole};
};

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

// A submit can run synchronously inside the first input handler or much later,
// after the page has replaced every node. Reuse the listeners across injections.
globalThis.__vaultSubmitGuard ??= (() => {
  const {formProperty, listen, safeSubmission} = globalThis.__vaultFormPolicy;
  const documents = new WeakMap();
  const plain = value => value.replace(/[\s\-\/.]/g, "");

  // A fixed-size Bloom filter keeps no plaintext copies and needs no expiry
  // or eviction, which would let an old copy escape on a later redraw. Matches
  // must be synchronous. A collision can only cancel an unsafe navigation.
  function valueFilter() {
    const bits = new Uint32Array(2048);
    const seeds = crypto.getRandomValues(new Uint32Array(4));
    function match(value, add) {
      for (let hash of seeds) {
        for (let i = 0; i < value.length; i++) hash = Math.imul(hash ^ value.charCodeAt(i), 16777619);
        const index = hash >>> 16, mask = 1 << (index & 31);
        if (add) bits[index >>> 5] |= mask;
        else if (!(bits[index >>> 5] & mask)) return false;
      }
      return true;
    }
    return {add: value => match(value, true), has: value => match(value, false)};
  }

  function protectedControl(guard, form, el) {
    const value = el.value;
    if (typeof value !== "string" || !value) return false;
    if (guard.values.has(value) || guard.cards?.has(plain(value))) return true;
    const sources = guard.digits.get(value);
    if (!sources) return false;
    // A single digit can also be a quantity or a search term. Protect the
    // original widget and OTP boxes, plus unlabelled copies after a redraw.
    const {codeBox, unrelatedField} = globalThis.__vaultDetectFields("helpers");
    if (guard.owners.has(form) || guard.owners.has(el) || codeBox(el)) return true;
    if (unrelatedField(el)) return false;
    return !sources.length || sources.some(source => {
      const box = source.deref();
      return !box?.isConnected || box.value !== value;
    });
  }

  function check(guard, event) {
    if (event.defaultPrevented) return;
    try {
      const form = event.target;
      if (safeSubmission(form, event.submitter)) return;
      // Cancel navigation only. Page submit handlers still need the values.
      for (const el of formProperty(form, "elements")) {
        if (protectedControl(guard, form, el)) return event.preventDefault();
      }
    } catch {
      event.preventDefault();
    }
  }

  function watch(el) {
    const doc = el.ownerDocument ?? document;
    let guard = documents.get(doc);
    if (!guard) {
      guard = {values: valueFilter(), digits: new Map(), owners: new WeakSet(), roots: new WeakSet()};
      guard.listener = event => check(guard, event);
      documents.set(doc, guard);
    }
    const root = el.getRootNode?.() ?? doc;
    // Submit does not cross a shadow boundary. Also guard the document in
    // case a framework remounts the controls outside the original shadow.
    const scopes = [doc.defaultView ?? window];
    if (root !== doc) scopes.push(root);
    for (const scope of scopes) {
      if (guard.roots.has(scope)) continue;
      // Capture even if the form stops propagation. Check again in bubble
      // in case a handler changed a previously safe POST.
      try {
        if (!listen(scope, "submit", guard.listener, true) || !listen(scope, "submit", guard.listener, false)) return null;
      } catch { return null; }
      guard.roots.add(scope);
    }
    return guard;
  }

  function remember(guard, el, {card, splitCode}) {
    const value = el.value;
    if (!value) return;
    if (splitCode) guard.values.add(splitCode); // Widgets may submit one hidden field.
    if (splitCode && /^\d$/.test(value)) {
      guard.owners.add(el);
      if (el.form) guard.owners.add(el.form);
      // At most eight boxes per code. After repeated remounts, treat a digit
      // as displaced permanently instead of retaining a history of weak refs.
      const sources = guard.digits.get(value);
      if (!sources) guard.digits.set(value, [new WeakRef(el)]);
      else if (sources.length && !sources.some(source => source.deref() === el)) {
        if (sources.length === 8) sources.length = 0;
        else sources.push(new WeakRef(el));
      }
    } else guard.values.add(value);
    if (card && /^\d+$/.test(plain(value))) {
      guard.cards ??= valueFilter();
      guard.cards.add(plain(value));
    }
  }

  function protect(assignments, options = {}) {
    for (const [el, value] of assignments) {
      const guard = watch(el);
      if (!guard) return false;
      // An earlier field's event can submit an already populated field.
      if (options.same ? options.same(el, value) : el.value === value) remember(guard, el, options);
    }
    return true;
  }

  return {watch, remember, protect};
})();

// Choose one payment section and produce ordered writes. Never submit a payment.
globalThis.__vaultCardPlan = (() => {
  // In a provider frame: its one card group (a frame may hold only the expiry or the
  // security code, without a number). Beside a frame: the top page's card fields in
  // the form or section around that frame, unless that section has a number of its own.
  function frameTargets(detection, focused, inFrame, options) {
    const {nodeContains} = globalThis.__vaultDetectFields("helpers");
    const {queryAll} = globalThis.__vaultFormPolicy;
    const {cardFields, cardForms, cardRole} = detection;
    let targets, sectionFrames = null;
    if (inFrame) {
      targets = cardForms.length > 1 ? cardForms.find(group => group.includes(focused)) : cardForms[0] ?? cardFields;
      if (!targets) return {error: "Several card forms found. Fill this form manually."};
    } else {
      // The frame element the card picker is anchored to (inline.js, same isolated world).
      const element = typeof options.token === "string" ? globalThis.__vaultInline?.frameAnchor?.(options.token) : null;
      if (!element) return {error: "The payment form changed. Press the card field again."};
      let scope = element.closest?.("form") ?? element.closest?.("fieldset,[role=group]") ??
        element.closest?.("section,article,aside,dialog,[role=form],[role=region],[role=dialog]");
      for (let node = element.parentElement, depth = 0; !scope && node && depth < 6; node = node.parentElement, depth++) {
        if (cardFields.some(el => node.contains(el))) scope = node;
      }
      targets = scope ? cardFields.filter(el => nodeContains(scope, el)) : [];
      if (targets.some(el => cardRole(el) === "cc-number")) targets = [];
      // The frame elements of this section by name and address, so a page with several
      // card forms of one provider keeps them apart. Never a field value.
      const elements = scope ? queryAll(scope, "iframe,frame") : [element];
      if (!elements.includes(element)) elements.push(element);
      sectionFrames = elements.map(el => ({name: el.name ?? el.getAttribute?.("name") ?? "", src: el.src ?? ""}));
    }
    return {targets, sectionFrames};
  }

  // partial: one part of a checkout split over frames; the number may be elsewhere.
  function plan(targets, credential, cardRole, partial) {
    if (credential?.mode !== "card" || typeof credential.number !== "string" || !credential.number) return {error: "Invalid fill response."};
    const digits = value => String(value ?? "").replace(/\D/g, "");
    const number = digits(credential.number);
    // A month outside 1–12 is a broken entry: never write it.
    const monthValue = Number(digits(credential.expMonth));
    const month = monthValue >= 1 && monthValue <= 12 ? monthValue : null;
    let year = Number(digits(credential.expYear)) || null;
    if (year !== null && year < 100) year += 2000;
    const two = value => String(value).padStart(2, "0").slice(-2);
    const months = ["jan", "feb", "mar|maa|mär|mrt", "apr|avr", "may|mai|mei", "jun|jui?n", "jul|juil", "aug|aoû|aou", "sep", "oct|okt", "nov", "dec|dez|déc"];
    const brands = {amex: "amex|american express", mastercard: "mastercard|master card|^mc$", visa: "visa", discover: "discover",
      "diners club": "diners", jcb: "jcb", maestro: "maestro", unionpay: "unionpay|union pay|cup", rupay: "rupay", mir: "mir"};
    const brand = String(credential.brand ?? "").trim();
    const brandSource = Object.values(brands).find(pattern => new RegExp(pattern, "i").test(brand)) ?? brand.replace(/[^\w ]/g, "");
    const brandPattern = brand && brandSource ? new RegExp(brandSource, "i") : null;
    // Format hints come from the placeholder, aria-label or visible label ("Expiry (MM/YY)").
    const hint = el => `${el.placeholder ?? ""} ${el.getAttribute?.("aria-label") ?? ""} ${Array.from(el.labels ?? [], label => label.textContent).join(" ")}`;
    const holder = String(credential.cardholderName ?? "").trim().split(/\s+/).filter(Boolean);
    function expiry(el) {
      if (!month || !year) return null;
      const pattern = /\b(mm|MM)\s*([\/\-. ]?)\s*(yyyy|YYYY|jjjj|aaaa|yy|YY|jj|aa)\b/.exec(hint(el));
      const full = pattern ? pattern[3].length === 4 : false;
      const separator = pattern ? hint(el).slice(pattern.index + 2, pattern.index + pattern[0].length - pattern[3].length) : "/";
      // "MM / YY" with maxlength 5 takes "09/28": try the trimmed separator before none.
      for (const between of new Set([separator, separator.trim(), ""])) {
        const value = `${two(month)}${between}${full ? year : two(year)}`;
        if (!(el.maxLength > 0) || value.length <= el.maxLength) return value;
      }
      return null;
    }
    function wanted(el) {
      const role = cardRole(el);
      if (el.tagName === "SELECT") {
        const options = [...el.options].filter(option => !option.disabled);
        const text = option => `${option.value} ${option.textContent}`.trim().toLowerCase();
        let match;
        if (role === "cc-exp-month" && month) match = options.find(option => [option.value, option.textContent].some(value => Number(digits(value)) === month && digits(value).length <= 2)) ??
          options.find(option => new RegExp(`^(${months[month - 1]})`, "i").test(option.textContent.trim()));
        if (role === "cc-exp-year" && year) match = options.find(option => [option.value, option.textContent].some(value => [String(year), two(year)].includes(digits(value))));
        if (role === "cc-exp" && month && year) match = options.find(option => digits(option.value) === `${two(month)}${two(year)}` || digits(option.value) === `${two(month)}${year}`);
        if (role === "cc-type" && brandPattern) match = options.find(option => brandPattern.test(text(option)));
        return match ? match.value : null;
      }
      switch (role) {
        case "cc-number": return number;
        case "cc-name": return credential.cardholderName || null;
        // A one-word holder goes into the given name; the family name stays empty.
        case "cc-given-name": return holder.length > 1 ? holder.slice(0, -1).join(" ") : holder[0] ?? null;
        case "cc-family-name": return holder.length > 1 ? holder.at(-1) : null;
        case "cc-exp-month": return month ? (el.maxLength === 1 ? String(month) : two(month)) : null;
        case "cc-exp-year": return year ? (el.maxLength === 2 || /\b(yy|jj|aa)\b/i.test(hint(el)) && !/yyyy|jjjj|aaaa/i.test(hint(el)) ? two(year) : String(year)) : null;
        case "cc-exp": return expiry(el);
        case "cc-csc": return credential.securityCode || null;
        case "cc-type": return brand || null;
        default: return null;
      }
    }
    // Sites reformat card values as they are typed, so compare digits where they matter.
    const same = (el, value) => el.tagName === "SELECT" || ["cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc"].includes(cardRole(el))
      ? digits(el.value) === digits(value) && (el.tagName !== "SELECT" || el.value === value) : el.value === value;
    // Never write card data into a field the user cannot see: tiny (1px "sr-only"),
    // clipped away, or placed outside the page (left:-9999px). Such fields are
    // skipped; a hidden number field refuses the fill.
    const seen = el => {
      const box = el.getBoundingClientRect?.();
      if (!box) return true;
      if (box.width < 4 || box.height < 4) return false;
      const view = el.ownerDocument?.defaultView ?? globalThis, page = el.ownerDocument?.documentElement;
      const x = view.scrollX ?? 0, y = view.scrollY ?? 0;
      if (box.right + x <= 0 || box.bottom + y <= 0) return false;
      const width = Math.max(page?.scrollWidth ?? 0, view.innerWidth ?? 0), height = Math.max(page?.scrollHeight ?? 0, view.innerHeight ?? 0);
      if ((width && box.left + x >= width) || (height && box.top + y >= height)) return false;
      const css = (view.getComputedStyle ?? globalThis.getComputedStyle)?.(el);
      if (css && /^inset\(\s*50%|^rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(`${css.clipPath ?? ""}${css.clip ?? ""}`.replace(/^none/, ""))) return false;
      return true;
    };
    if (targets.some(el => cardRole(el) === "cc-number" && !seen(el))) return {error: "The card number field is hidden. Fill this form manually."};
    targets = targets.filter(seen);
    const roles = targets.map(el => cardRole(el));
    if (roles.filter(role => role === "cc-number").length > 1) return {error: "This card form splits the number across fields. Fill it manually."};
    // Two security-code or expiry targets mean two cards or a split field: never guess.
    if (["cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"].some(kind => roles.filter(role => role === kind).length > 1)) {
      return {error: "This form has more than one security code or expiry field. Fill it manually."};
    }
    const assignments = targets.map(el => [el, wanted(el)]).filter(([, value]) => typeof value === "string" && value);
    if (assignments.some(([el, value]) => el.tagName !== "SELECT" && el.value && !same(el, value))) return {error: "The card fields already contain text. Clear them to choose another card."};
    if (!partial && !assignments.some(([el]) => cardRole(el) === "cc-number")) return {error: "This card does not contain the values this form needs."};
    return {assignments, same};
  }

  return {frameTargets, plan};
})();

// Resolve targets without writing or dispatching page events.
globalThis.__vaultFillPlan = (() => {
  function select(operation, options, detection) {
    const {passwords, usernames, codeFields} = detection;
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement || focused?.contentDocument?.activeElement) focused = focused.shadowRoot?.activeElement ?? focused.contentDocument.activeElement;
    const requested = operation.replace(/^inspect-/, "");
    if (requested === "card-frame" || requested === "card-top") {
      const frame = globalThis.__vaultCardPlan.frameTargets(detection, focused, requested === "card-frame", options);
      return {mode: "card", partial: true, ...frame};
    }
    const cardForm = detection.cardForms.length > 1 ? detection.cardForms.find(group => group.includes(focused)) : detection.cardForms[0];
    const mode = operation === "inspect"
      ? (detection.cardFields.includes(focused) ? "card" : codeFields.length ? "code" : passwords.length || usernames.length || !detection.cardForms.length ? "login" : "card")
      : operation === "inspect-password" ? "login" : requested;
    if (operation === "inspect-password" && (passwords.length !== 1 || passwords[0].value || codeFields.length)) return {error: "No empty password continuation field."};
    let targets = [];
    if (mode === "card") {
      if (!cardForm) return {error: detection.cardForms.length ? "Several card forms found. Focus the card number field and try again." : "No card fields found. Focus the card number field and try again."};
      targets = cardForm;
    } else if (mode === "code") {
      targets = detection.codeTargets;
      if (!targets.length) return {error: "No unambiguous verification-code field found. Focus the code field and try again."};
    } else {
      if (passwords.length > 1) return {error: "Several password fields found. Vault does not fill password-change forms yet."};
      const password = passwords[0];
      const sameForm = usernames.filter(el => !password || (el.form === password.form && el.ownerDocument === password.ownerDocument));
      if (sameForm.length === 1) targets.push(sameForm[0]);
      if (password) targets.push(password);
      if (!targets.length) return {error: "No login fields found. Open the login form, then click Vault again."};
    }
    return {mode, targets};
  }

  function inspect(operation, options) {
    const detection = globalThis.__vaultDetectFields();
    const selection = select(operation, options, detection);
    if (selection.error) return selection;
    // A split code may have only one labelled box. Check every selected box.
    if (!selection.targets.every(globalThis.__vaultFormPolicy.allowedAction)) {
      return {error: "This form submits to another website. Vault has not filled it."};
    }
    return {...selection, detection};
  }

  // Text the user typed stays, except in the username field an inline pick was made for.
  function keepsText(el, value, {replaceTarget, detection}) {
    return Boolean(el.value) && el.value !== value && !(el === replaceTarget && detection.classify(el) === "username");
  }

  // The account a password step shows (security-review/14, 71). An automatic fill needs one
  // sign of the expected account and no sign of another.
  const normalized = value => String(value ?? "").normalize("NFC").replace(/\p{Cf}/gu, "").trim().toLowerCase();
  // A hidden or unlabelled input that carries the account, by what the page declares. A whole
  // name counts, not a part of it: "user[email]" and "hiddenEmail", not "login_challenge".
  function accountInput(el) {
    if (!["hidden", "text", "email", "tel", ""].includes(el.type)) return false;
    if (el.type === "email" || String(el.autocomplete ?? "").toLowerCase().split(/\s+/).some(token => ["username", "email"].includes(token))) return true;
    return [el.name, el.id].some(value => {
      const words = String(value ?? "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join(" ");
      return !/^(remember|is|has) /.test(words) &&
        /(^| )(user ?name|user|login|e ?mail( address)?)$|^((account|user|login|profile|hidden) )*identifier$/.test(words);
    });
  }
  // Every address in displayed text, whole: "evil-user@example.com" and
  // "user@example.com.evil.com" are other addresses than "user@example.com".
  function addresses(text) {
    return text.split(/[\s<>()[\],;:"\u201c\u201d\u00ab\u00bb]+/).filter(part => part.includes("@"))
      .map(part => normalized(part.replace(/^(['\u2018])(.*)['\u2019]$/, "$2").replace(/[.!?\u2026]+$/, "")));
  }
  // A gap that is narrower than most word spaces and has no space in the page's text. An
  // address on both sides of it is read as one.
  const thin = "\u2009";
  // Marks that page text cannot hold, because its spaces are collapsed and these are removed:
  // a space at the edge of a box, a space at the edge of a link or button, a form field around
  // its value, and an inline element around its whole text.
  const boxEdge = "\u2002", linkEdge = "\u2003", field = "\ufffc", whole = "\u2061";
  const clean = value => value.replace(/[\ufffc\u2061]/g, "").trim().replace(/\s+/g, " ");
  // What stands between two pieces of text, by where they are on screen: styles such as
  // inline-block and flex split elements that a person reads as one word, and the reverse.
  function separator(before, after, space, broke) {
    if (!before) return "";
    const height = Math.min(before.height, after.height);
    const sameRow = Math.min(before.bottom, after.bottom) - Math.max(before.top, after.top) > height / 2;
    const gap = Math.max(before.left, after.left) - Math.min(before.right, after.right);
    if (sameRow && gap < height * (space && !broke ? 0.05 : 0.12)) return "";
    const apart = space || gap >= height * 0.35 ? " " : thin;
    if (broke) return sameRow && gap < height * 1.5 ? apart : "\n";
    // Without a space, text that continues on the next row was wrapped inside a word.
    return sameRow || space ? apart : "";
  }
  // For screen readers only: a box of at most one pixel that hides the rest.
  function clipped(el, css) {
    const box = el.getBoundingClientRect();
    return css.overflow !== "visible" && (box.width <= 1 || box.height <= 1);
  }
  // What groups a block with its neighbours: its parent, but never beyond a section of the page.
  const sections = ["HEADER", "NAV", "MAIN", "FOOTER", "ASIDE", "SECTION", "ARTICLE", "FORM", "DIALOG"];
  const landmarks = ["banner", "navigation", "main", "contentinfo", "complementary", "region", "article", "form", "search", "dialog", "alertdialog"];
  const groupOf = block => sections.includes(block.tagName) || landmarks.includes(block.getAttribute("role")) ? block : block.parentElement ?? block;
  // The displayed lines of a document and its open shadow roots, each with the groups its text
  // starts and ends in.
  function displayedLines(doc, rendered) {
    const view = doc.defaultView ?? globalThis;
    const lines = [];
    let last = null, space = false, broke = false, edge = "";
    function append(boxes, value, before, block) {
      const between = separator(last, boxes[0], before, broke), group = groupOf(block);
      if (!last || between === "\n") lines.push({text: value, start: group, end: group});
      else { const line = lines.at(-1); line.text += (between === " " && edge ? edge : between) + value; line.end = group; }
      last = boxes.at(-1); space = broke = false; edge = "";
    }
    // The value of a field stands where a person reads it: "Username: [admin] Edit".
    function addField(el, block) {
      const box = el.getBoundingClientRect();
      if (el.type === "hidden" || !rendered(el) || !(box.width > 0 && box.height > 0)) return;
      const readable = el.tagName === "INPUT" ? ["text", "email", "tel", "url", "number", "search", ""].includes(el.type) : el.tagName === "SELECT";
      const value = el.tagName === "SELECT" ? el.selectedOptions?.[0]?.textContent : el.value;
      append([box], field + (readable ? clean(value ?? "") : "") + field, space, block);
    }
    function add(node, marked, block) {
      const {data} = node, start = data.search(/\S/);
      if (start < 0) { space ||= data !== ""; return; }
      const range = doc.createRange();
      range.setStart(node, start); range.setEnd(node, data.trimEnd().length);
      const boxes = [...range.getClientRects()].filter(box => box.width > 0 && box.height > 0);
      if (!boxes.length) return;
      append(boxes, marked ? whole + clean(data) + whole : clean(data), space || start > 0, block);
      space = /\s$/.test(data);
    }
    function walk(el, shown, block) {
      const css = view.getComputedStyle(el), {display} = css;
      if (display === "none") return;
      // A contact link names the site's address, not the account.
      const contact = el.tagName === "A" && /^mailto:/i.test(el.getAttribute("href") ?? "");
      if (el.tagName === "BR" || contact || clipped(el, css)) { broke = true; return; }
      if (["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName)) { addField(el, block); return; }
      const inline = /^(inline|contents|ruby)/.test(display);
      const action = ["A", "BUTTON", "SUMMARY"].includes(el.tagName) || ["button", "link"].includes(el.getAttribute("role"));
      const crossed = () => { broke ||= !inline; if (!/^(inline|contents)$/.test(display)) edge = boxEdge; else if (action) edge ||= linkEdge; };
      // An element with display: contents has no box of its own.
      if (display !== "contents") shown = rendered(el);
      if (!inline) block = el;
      crossed();
      const slotted = el.tagName === "SLOT" ? el.assignedNodes({flatten: true}) : [];
      for (const node of slotted.length ? slotted : (el.shadowRoot ?? el).childNodes) {
        if (node.nodeType === 3) { if (shown) add(node, display === "inline" && el.childNodes.length === 1, block); }
        else if (node.nodeType === 1) walk(node, shown, block);
      }
      crossed();
    }
    walk(doc.documentElement, true, doc.documentElement);
    return lines;
  }

  // A sentence starts a line or a box, or follows a sentence, also behind a symbol. Not a link:
  // "You must be [signed in as admin]" states nothing.
  const opening = "(?:^|[.!?,;:)|\u00b7\u2022]\\s+|[(\u2002\u2009]\\s*|\\s[-\u2013\u2014]\\s+)(?:[^\\p{L}\\p{N}\\s\ufffc]+\\s*)?";
  const statement = (start, forms) => new RegExp(`${start}(?:${forms.join("|")})(?=(.*)$)`, "gu");
  const sentence = (...forms) => statement(opening, forms);
  // "Signed in as admin", "You are logged in as admin. Not you?".
  const signedIn = sentence("(?:you(?: are|['\u2019]re) )?(?:(?:currently|already|now) )?(?:signed|logged|signing|logging)[ -]in as\\s?:?(?=\\s|$)",
    "(?:(?:je|u) bent |du bist |sie sind )?(?:ingelogd|aangemeld|eingeloggt|angemeldet) als\\s?:?(?=\\s|$)");
  // "Username: admin". Its colon makes it a statement behind a link too, but not in "your [account]:".
  const label = statement(`(?:${opening}|(?<!(?:^|\\s)(?:an?|the|your|my|this|to|for|of|in|with|and|or))\u2003)`, ["(?:user ?name|user|account|gebruikersnaam|gebruiker|benutzername|benutzer|konto)\\s?:"]);
  // "Enter your password for admin", "... for the admin account".
  const prompt = sentence("(?:please )?(?:(?:enter|type|provide|confirm|verify|re-?enter) )?(?:(?:your|the) )?(?:current )?password for(?: (?:the )?(?:account|user(?: ?name)?):?(?=\\s))?(?=\\s|$)",
    "(?:(?:voer|vul) )?(?:(?:je|uw|het) )?wachtwoord (?:in )?voor(?=\\s|$)", "(?:(?:geben sie|gib) )?(?:(?:ihr|dein|das) )?passwort f\u00fcr(?=\\s|$)");
  // "Enter admin's password".
  const owner = sentence("(?:please )?(?:enter|type|provide|confirm|verify|re-?enter)(?= [^\\s]+['\u2019]s (?:current )?(?:password|passcode)(?![\\p{L}\\p{N}]))");
  // What can follow the name on its line: a way out, or where the account is signed in.
  const aside = /\s+(?:(?:on|at|to|with|via|for|op|bij|bei|auf|mit)\s|not (?:you|\S+\?)|edit|modify|switch|change|sign ?out|log ?out|use (?:another|a different)|niet (?:jij|u)|nicht (?:du|sie)|uitloggen|afmelden|abmelden|wechseln|wijzig|bewerk|bearbeiten|\u00e4ndern|(?:ein|in)$).*$/u;
  // What can stand in the place of a name, by form. A name such as "security" or "help" is an
  // account after "Signed in as" and "Username:"; only a prompt can state a purpose.
  const word = "(?![\\p{L}\\p{N}_@.+-])";
  const determiner = "(?:an?|the|your|my|this|that|another|een|de|het|je|uw|dit|deze|eine?|einen|der|die|das|den|dein|ihr|diese)\\s";
  const noName = {
    signedIn: new RegExp(`^(?:${determiner}|(?:someone|somebody|long as|part of|usual)${word})`, "u"),
    label: new RegExp(`^(?:${determiner}|(?:edit|modify|change|switch|forgot|sign ?(?:in|out)|log ?(?:in|out)|wijzig|bewerk|\u00e4ndern|bearbeiten|uitloggen|afmelden|abmelden)${word})`, "u"),
    prompt: new RegExp(`^(?:${determiner}|(?:these|those|each|every|any|all|to|and|or|if|before)\\s|(?:security|verification|confirmation|access|authentication)${word})`, "u"),
    owner: new RegExp(`^(?:user|someone|somebody|today|what|here|it|that)${word}`, "u"),
  };
  // Between a label and its field: "Username (required): [admin]".
  const qualifier = /^[\s*()]*(?:(?:required|optional|verplicht|optioneel|erforderlich)[\s*():]*)?(?=\ufffc|$)/u;
  const greeting = /^(?:welcome(?: back|(?! back))|hi|hello|hey|welkom(?: terug|(?! terug))|hallo|willkommen(?: zur\u00fcck|(?! zur\u00fcck)))[,!]?\s+/u;
  // A sentence that gives advice or a condition names no account.
  const advice = /\b(?:must|if|unless|only|not|never|cannot|ask|contact|reset|forgot|change|moet|vraag|muss|m\u00fcssen|wenn)\b/u;
  // The places for an account around an inline element that holds just a name.
  const ends = "\\s*(?:$|[.,;:!?)\u2002\u2003])";
  const places = [
    ["(?:^|[\u2002\u2003.!?,;:]\\s*)(?:(?:please )?(?:enter|type|provide|confirm|verify|sign in to|log in to) )?$", `^['\u2019]s (?:current )?(?:password|passcode|account)(?: to continue)?${ends}`],
    [`${greeting.source}$`, "^[,.!]?\\s+(?:please )?(?:enter|type|provide|confirm|verify) (?:your|the) (?:current )?(?:password|passcode)(?![\\p{L}\\p{N}])"],
    ["\\b(?:continue|proceed) as $", `^${ends}`],
    ["\\bpassword for (?:(?:the|your|my) )?(?:(?:account|user(?: ?name)?):? )?$", `^(?: account)?(?: to continue)?${ends}`],
  ].map(([before, after]) => [new RegExp(before, "u"), new RegExp(after, "u")]);
  function markedName(line, username) {
    const parts = line.split(whole), beside = "[\\p{L}\\p{N}_@+\\-]";
    const text = (from, to) => parts.slice(from, to).join("").replaceAll(thin, "").normalize("NFC").replace(/\p{Cf}/gu, "").toLowerCase();
    return parts.some((part, i) => {
      if (i % 2 === 0 || normalized(part) !== username) return false;
      // Everything around it, so that elements beside it cannot make it a part of another name.
      const before = text(0, i), after = text(i + 1);
      return !new RegExp(`${beside}\\.?$`, "u").test(before) && !new RegExp(`^\\.?${beside}`, "u").test(after) &&
        places.some(([left, right]) => left.test(before) && right.test(after));
    });
  }
  const fields = /\ufffc[^\ufffc]*\ufffc/gu;
  // What one line says about the account: true, false, or nothing. A name stands on the line
  // below when this line ends before it.
  function lineSigns(lines, i, username) {
    const line = lines[i].text, below = n => normalized(lines[i + n]?.text);
    const found = addresses(line.replaceAll(thin, "").replaceAll(whole, "").replace(fields, " "));
    if (found.length) return found.map(address => address === username);
    const is = name => name === username || name.replace(/[\s.,!?;:)\u2026\u25be\u25bc\u203a]+$/u, "") === username;
    const names = text => is(text) || is(text.replace(aside, ""));
    const firstWords = text => text.split(/[.,;!?\u2026]+(?:\s|$)|\s[|\u00b7\u2022\u2013\u2014-]\s|\s*\(/u)[0].trim();
    function named(text, kind) {
      // A field after the words holds the whole name; what follows it is another thing.
      const value = text.replace(kind === "label" ? qualifier : /^\s*/u, "").match(/^\ufffc([^\ufffc]*)\ufffc/u)?.[1];
      if (value !== undefined) return value ? [value === username] : [];
      const stated = text.split(/[\ufffc\u2002\u2003]/u).map(part => part.trim()).find(Boolean) ?? "";
      // "the admin account" and "admin's password" hold a name of one word.
      const slot = kind === "prompt" ? stated.match(/^the (?!same |new |selected |right |correct |linked |existing |current |following )(\S+) account(?![\p{L}\p{N}])/u)
        : kind === "owner" ? stated.match(/^(\S+)['\u2019]s /u) : null;
      const name = slot?.[1] ?? firstWords(stated);
      if ((!slot && names(stated)) || names(name)) return [true];
      // "Signed in as Ada Lovelace (admin)". A label or a prompt states the username itself.
      // The brackets follow the name directly, also when the name is a link or a box.
      const brackets = kind === "signedIn" ? text.slice(text.indexOf(stated)).match(/^[^()\ufffc\u2002\u2003]*\s*\(([^()]+)\)/u) : null;
      const inBrackets = brackets?.[1];
      if (inBrackets && is(inBrackets.trim())) return [true];
      return !name || noName[kind].test(slot ? name : stated) || (kind === "prompt" && namesSite(name)) ? [] : [false];
    }
    const words = normalized(line), signs = [];
    for (const [kind, form] of Object.entries({signedIn, label, prompt, owner}))
      for (const [, rest] of words.matchAll(form)) {
        const next = below(1), under = rest.trim() === "" || (kind === "label" && next.startsWith(field) && rest.replace(qualifier, "") === "");
        // Another label below names no account.
        const said = under && /:$/u.test(next) ? [] : named(under ? next : rest, kind);
        // An account card: a person's name, and the address of the account right below it in
        // the same group. A label states the username itself, so an address does not excuse it.
        const person = lines[under ? i + 1 : i], address = lines[under ? i + 2 : i + 1];
        const card = kind === "signedIn" && said[0] === false && username.includes("@") && address?.start === person.end && names(normalized(address.text));
        signs.push(...(card ? [true] : said));
      }
    if (signs.length) return signs;
    // The name alone, maybe after a greeting or beside its initial. A username can be an
    // ordinary word, and a greeting can show a person's name, so other text says nothing.
    for (const part of words.split(fields)) {
      const alone = part.trim(), greeted = alone.replace(greeting, "");
      if (names(greeted) || (greeted !== alone && names(firstWords(greeted))) || (alone[0] === username[0] && names(alone.replace(/^\S\s+/u, "")))) return [true];
    }
    return !advice.test(words) && markedName(line, username) ? [true] : [];
  }
  // "Enter your password for Example" on example.com names the website.
  function namesSite(name) {
    const first = name.split(/[^\p{L}\p{N}]+/u)[0];
    return first.length > 2 && location.hostname.replace(/[^a-z0-9]/g, "").includes(first);
  }
  function showsAccount({roots, allInputs, classify, visible, rendered}, expected) {
    const username = normalized(expected);
    if (!username) return false;
    const signs = [];
    for (const el of allInputs) {
      const role = classify(el, true);
      if (role !== "username" && (role || !accountInput(el))) continue;
      // An empty visible field asks for an account. An empty hidden one says nothing.
      if (visible(el, true) || normalized(el.value)) signs.push(normalized(el.value) === username);
    }
    const inputs = new Set(allInputs);
    for (const el of roots.flatMap(root => [...root.querySelectorAll("*")])) {
      if (inputs.has(el) || !rendered(el)) continue;
      for (const name of ["data-email", "data-identifier"]) {
        const value = normalized(el.getAttribute?.(name));
        if (value) signs.push(value === username);
      }
    }
    for (const doc of roots) {
      if (!doc.documentElement) continue;
      displayedLines(doc, rendered).forEach((_, i, lines) => signs.push(...lineSigns(lines, i, username)));
    }
    return signs.length > 0 && signs.every(Boolean);
  }

  function plan(selection, credential, options) {
    const {mode, targets, partial, detection} = selection;
    const {passwords, codeFields, classify, cardRole} = detection;
    if (mode === "card") return globalThis.__vaultCardPlan.plan(targets, credential, cardRole, partial);
    if (options.automaticPassword) {
      if (mode !== "login" || passwords.length !== 1 || passwords[0].value || codeFields.length) return {error: "The password form changed. Choose a login."};
      if (!showsAccount(detection, credential?.username)) return {error: "This page is for a different account. Choose a login."};
    }
    if (!credential || credential.mode !== mode) return {error: "Invalid fill response."};
    if (mode === "code" && (typeof credential.code !== "string" ||
      !Number.isFinite(credential.expiresAt) || credential.expiresAt <= Date.now() || (targets.length > 1 && targets.length !== credential.code.length))) {
      return {error: "The code expired or its fields changed. Click Vault again."};
    }
    // An automatic fill has confirmed the username field. Its text stays exactly as it is.
    const username = el => options.automaticPassword ? el.value : credential.username;
    const assignments = targets.map((el, i) => [el, mode === "code"
      ? (targets.length === 1 ? credential.code : credential.code[i])
      : classify(el) === "password" ? credential.password : username(el)]).filter(([, value]) => typeof value === "string");
    if (assignments.some(([el, value]) => keepsText(el, value, selection))) return {error: "The field already contains text. Clear it to choose another login."};
    if (!assignments.length) return {error: "This login does not contain the value this form needs."};
    const splitCode = mode === "code" && targets.length > 1 ? credential.code : undefined;
    return {assignments, splitCode};
  }

  return {inspect, plan, keepsText};
})();

// One short-lived submission permission per document. A redraw can be safe
// to fill without inheriting permission to submit.
globalThis.__vaultAutoSubmit = (() => {
  const {formProperty, formControls, controls, queryAll, listen, unlisten,
    destination, submitScore, allowedAction} = globalThis.__vaultFormPolicy;

  function submissionPlan(targets, detection, expectedURL) {
    const {inputs, classify, visible} = detection;
    const {nodeContains, nodeParent: parent} = globalThis.__vaultDetectFields("helpers");
    if (inputs.some(el => classify(el) === "new-password") || targets.some(el => !el.isConnected)) return null;
    const form = targets[0]?.form ?? null;
    if (targets.some(el => (el.form ?? null) !== form)) return null;
    const score = button => submitScore(button, visible, expectedURL);
    let scope = form ?? targets[0]?.parentElement;
    while (scope && scope !== form && !targets.every(el => nodeContains(scope, el))) scope = parent(scope);
    let buttons = [];
    while (scope) {
      const candidates = form && scope === form
        ? formControls(form, targets[0])
        : controls(scope).filter(button => !button.form || button.form === form);
      buttons = candidates.map(button => ({button, score: score(button)})).filter(candidate => candidate.score > 0);
      if (buttons.length) break;
      scope = parent(scope);
    }
    buttons.sort((a, b) => b.score - a.score);
    if (!buttons.length || buttons[1]?.score === buttons[0].score) return null;
    const submitter = buttons[0].button;
    const {action, raw, canFill} = destination(form, submitter);
    const method = (raw ?? "").trim().toLowerCase();
    const target = submitter.getAttribute("formtarget") === null ? (formProperty(form, "target") || "") : submitter.formTarget;
    if (!canFill) return null;
    return {form, scope, submitter, owner: submitter.form, action, method, target};
  }

  function observe(targets, token) {
    globalThis.__vaultLoginSubmission?.cleanup();
    delete globalThis.__vaultLoginSubmission;
    const doc = targets[0].ownerDocument ?? document, view = doc.defaultView ?? window;
    const form = targets[0].form, scope = form ?? targets[0].getRootNode?.() ?? doc;
    const observed = event => { if (event.type !== "submit" || !form || event.target === form) observation.observed = true; };
    const observation = {observed: false, cleanup() {
      unlisten(scope, "submit", observed, true);
      unlisten(view, "pagehide", observed, true);
      clearTimeout(timeout);
    }};
    listen(scope, "submit", observed, true);
    listen(view, "pagehide", observed, true);
    const timeout = setTimeout(() => {
      observation.cleanup();
      if (globalThis.__vaultLoginSubmission?.token === token) delete globalThis.__vaultLoginSubmission;
    }, 2000);
    return observation;
  }

  function handled(observation, mode, targets, url) {
    return observation.observed || location.href !== url ||
      (mode === "code" && targets.every(el => el.disabled && el.isConnected));
  }

  function arm(observation, token, url, {mode, targets, detection}) {
    const plan = submissionPlan(targets, detection, url);
    if (!plan) return false;
    globalThis.__vaultLoginSubmission = {...plan, cleanup: observation.cleanup, get observed() { return observation.observed; },
      mode, targets, values: targets.map(el => el.value), url, token};
    return true;
  }

  function submit(expectedURL, token) {
    const pending = globalThis.__vaultLoginSubmission;
    delete globalThis.__vaultLoginSubmission;
    const changed = () => {
      pending?.cleanup();
      return {error: "The login changed. Submit it manually."};
    };
    if (!pending || pending.token !== token || pending.url !== expectedURL ||
        location.href !== expectedURL || location.protocol !== "https:" || window !== window.top) return changed();
    if (handled(pending, pending.mode, pending.targets, expectedURL)) {
      pending.cleanup();
      return {submitted: true};
    }
    if (pending.targets.some(el => !el.isConnected || (el.form ?? null) !== pending.form)) return changed();
    const selection = globalThis.__vaultFillPlan.inspect(pending.mode, {});
    if (selection.error) return changed();
    return submitWhenReady(pending, selection);
  }

  async function submitWhenReady(pending, {targets, detection}) {
    const {visible} = detection;
    const unchanged = plan => plan && plan.form === pending.form && plan.submitter === pending.submitter &&
      plan.owner === pending.owner && plan.action === pending.action && plan.method === pending.method && plan.target === pending.target &&
      targets.length === pending.targets.length && targets.every((el, i) => el === pending.targets[i]);
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    try {
      const deadline = Date.now() + 1000;
      await Promise.race([new Promise(resolve => (globalThis.requestAnimationFrame ?? (fn => setTimeout(fn, 16)))(resolve)), delay(100)]);
      await delay(100);
      while (Date.now() <= deadline) {
        if (handled(pending, pending.mode, pending.targets, pending.url)) return {submitted: true};
        const plan = submissionPlan(targets, detection, pending.url);
        if (!unchanged(plan) || targets.some((el, i) => !visible(el, true) || !allowedAction(el) || el.value !== pending.values[i])) break;
        const {form, scope, submitter} = plan;
        if (submitter.disabled || submitter.matches?.(":disabled") || submitter.getAttribute("aria-disabled") === "true") {
          await delay(50); continue;
        }
        const realm = submitter.ownerDocument?.defaultView ?? globalThis;
        const elements = formProperty(form, "elements");
        const fields = elements ? [...elements] : queryAll(scope, "input,select,textarea");
        if ((form && !realm.HTMLFormElement.prototype.checkValidity.call(form)) || fields.some(el =>
          el.required && !el.disabled && (!el.checkValidity?.() || (!["checkbox", "radio"].includes(el.type) && !String(el.value ?? "").trim())))) break;
        // Validation can run page handlers. Never transfer authority to another owner.
        if (submitter.form !== pending.owner || targets.some(el => !el.isConnected || (el.form ?? null) !== pending.form)) break;
        if (form && submitter.form === form && ["submit", "image"].includes(submitter.type))
          realm.HTMLFormElement.prototype.requestSubmit.call(form, submitter);
        else submitter.click();
        return {submitted: true};
      }
      return {error: "Filled. Submit the form to continue."};
    } catch { return {error: "Filled. Submit the form to continue."}; }
    finally { pending.cleanup(); }
  }

  return {observe, handled, arm, submit};
})();

// Only this module writes field values and dispatches framework events.
globalThis.__vaultFillExecutor = (() => {
  const {allowedAction} = globalThis.__vaultFormPolicy;
  const {watch, remember, protect} = globalThis.__vaultSubmitGuard;

  function write(el, value, options = {}) {
    const {sensitive = true, unchanged = false} = options;
    const guard = sensitive && watch(el);
    if (sensitive && !guard) return false;
    const realm = el.ownerDocument?.defaultView ?? globalThis;
    if (!unchanged) {
      const prototype = el.tagName === "SELECT" ? realm.HTMLSelectElement.prototype : realm.HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(prototype, "value").set.call(el, value);
    }
    // The first input handler can immediately copy and submit the value.
    if (guard) remember(guard, el, options);
    if (unchanged) return true;
    el.dispatchEvent(new realm.Event("input", {bubbles: true, composed: true}));
    el.dispatchEvent(new realm.Event("change", {bubbles: true, composed: true}));
    return true;
  }

  function fillCard({partial, detection}, {assignments, same}, expectedURL) {
    const {visible, cardRole} = detection;
    if (!protect(assignments, {card: true, same})) return {error: "Vault cannot protect this form."};
    for (const [el, value] of assignments) {
      // Revalidate after each event: framework handlers can replace fields/forms.
      if (!el.isConnected || !visible(el) || location.href !== expectedURL || !allowedAction(el)) {
        return {error: "The form changed while filling. Check the fields before continuing."};
      }
      if (!write(el, value, {card: true, unchanged: same(el, value)})) return {error: "Vault cannot protect this form."};
    }
    if (location.href !== expectedURL || assignments.some(([el, value]) => !el.isConnected || !visible(el) || !allowedAction(el) || !same(el, value))) {
      return {error: "The form changed while filling. Check the fields before continuing."};
    }
    return partial ? {filled: true, roles: assignments.map(([el]) => cardRole(el))} : {filled: true};
  }

  function fillLogin(selection, {assignments, splitCode}, credential, expectedURL, token) {
    const {mode, targets} = selection;
    let {passwords, visible} = selection.detection;
    const auto = globalThis.__vaultAutoSubmit;
    const sensitive = el => mode === "code" || passwords.includes(el);
    // The page has had the password, whatever happens next: an automatic fill is used up.
    let delivered = false;
    const failed = error => ({error, ...(delivered ? {delivered} : {})});
    if (!protect(assignments.filter(([el]) => sensitive(el)), {splitCode})) return {error: "Vault cannot protect this form."};
    const originalTargets = targets.map(el => ({el, form: el.form}));
    const observation = token && auto.observe(targets, token);
    let canSubmit = false;
    try {
      for (let i = 0; i < assignments.length; i++) {
        let [el, value] = assignments[i];
        if (mode === "login" && passwords.includes(el)) {
          selection.detection = globalThis.__vaultDetectFields();
          ({passwords, visible} = selection.detection);
          const {allInputs, codeFields, classify} = selection.detection;
          if (passwords.length !== 1 || codeFields.length) return failed("The password form changed. Choose a login.");
          if (passwords[0] !== el) {
            const account = allInputs.filter(input => classify(input, true) === "username");
            if (!account.length || account.some(input => input.value !== credential.username)) return failed("The account changed. Choose a login.");
            targets[targets.indexOf(el)] = passwords[0];
            el = passwords[0]; assignments[i] = [el, value];
          }
        }
        if (globalThis.__vaultFillPlan.keepsText(el, value, selection)) return failed("The field already contains text. Clear it to choose another login.");
        // Revalidate after each event: framework handlers can replace fields/forms.
        if (!el.isConnected || !visible(el) || !globalThis.__vaultDetectFields().allInputs.includes(el) || location.href !== expectedURL ||
            !allowedAction(el)) {
          return failed("The form changed while filling. Check the fields before continuing.");
        }
        const password = mode === "login" && passwords.includes(el);
        if (!write(el, value, {sensitive: sensitive(el), unchanged: el.value === value, splitCode})) return failed("Vault cannot protect this form.");
        delivered ||= password;
        globalThis.__vaultInline?.filledByVault?.(el);
      }
      const stage = mode === "code" ? {} : {loginStage: passwords.length ? "password" : "username"};
      if (observation && auto.handled(observation, mode, targets, expectedURL)) return {filled: true, ...stage};
      // Every write passed its own preflight. React can unmount the login
      // synchronously in the last input handler. Never submit its replacement.
      if (mode === "login" && assignments.some(([el]) => !el.isConnected) &&
          assignments.every(([el, value]) => !el.isConnected || (el.value === value && allowedAction(el)))) {
        return {filled: true, ...stage, transitioned: true, canSubmit: false};
      }
      if (assignments.some(([el, value]) => el.value !== value || !el.isConnected || !visible(el, true) || !allowedAction(el)) || location.href !== expectedURL) {
        return failed("The form changed while filling. Check the fields before continuing.");
      }
      if (!observation) return {filled: true};
      const originalOwners = originalTargets.every(({el, form}, i) => el === targets[i] && el.form === form);
      const complete = assignments.length === targets.length && assignments.every(([, value]) => value.length > 0);
      canSubmit = originalOwners && complete && auto.arm(observation, token, expectedURL, selection);
      return {filled: true, ...stage, canSubmit};
    } finally {
      if (!canSubmit && observation) observation.cleanup();
    }
  }

  return {write, fillLogin, fillCard};
})();
// Chrome serializes the last injected script's result.
void 0;


// Runs in Chrome's isolated world for explicit filling or a selected-account
// continuation bound by the worker to its tab, origin and document.
// Submission is a separate, one-shot document-bound operation.
// No field values or DOM contents are returned to the worker.
globalThis.__vaultPageFields = function pageFields(operation, expectedURL, credential, options = {}) {
  if (operation === "submit-login") return globalThis.__vaultAutoSubmit.submit(expectedURL, credential?.submissionToken);
  // Card fields in a payment provider's frame, and the top page's part of that
  // checkout (security-review/64). The worker binds both to the frame of the gesture.
  const inFrame = operation === "inspect-card-frame" || operation === "card-frame";
  if (location.href !== expectedURL || location.protocol !== "https:" || (inFrame ? window === window.top : window !== window.top)) {
    return {error: "The page changed. Click Vault again on the login page."};
  }
  if (operation === "login" && options.replaceUsernameToken &&
      globalThis.__vaultInline?.editedSince?.(options.replaceUsernameToken, options.pickedEdit)) return {superseded: true};
  const planner = globalThis.__vaultFillPlan;
  const selection = planner.inspect(operation, options);
  if (selection.error) return selection;
  const {mode, partial, targets, sectionFrames, detection} = selection;
  if (operation.startsWith("inspect")) {
    if (!partial) return {mode};
    const roles = targets.map(el => detection.cardRole(el)).filter(Boolean);
    return {mode, roles, ...(sectionFrames ? {frames: sectionFrames} : {})};
  }
  // Only an explicit inline pick carries this token. It resolves to the field that very
  // picker is anchored to; no other fill may replace text the user typed.
  selection.replaceTarget = mode === "login" && !options.automaticPassword && options.replaceUsernameToken
    ? globalThis.__vaultInline?.loginAnchor?.(options.replaceUsernameToken) ?? null : null;
  const plan = planner.plan(selection, credential, options);
  if (plan.error) return plan;
  const executor = globalThis.__vaultFillExecutor;
  if (mode === "card") return executor.fillCard(selection, plan, expectedURL);
  return executor.fillLogin(selection, plan, credential, expectedURL, options.submissionToken);
}
;
// Safari isolated world only. Called again immediately before filling/capturing.
// Passwords are read on explicit Save or a trusted submit, never on keystrokes.
globalThis.__vaultPasswordFields = function passwordFields(operation, expectedURL, credential = null, options = {}) {
  if (window !== window.top || location.href !== expectedURL || location.protocol !== "https:" || document.visibilityState !== "visible") return {error: "The page changed."};
  const visible = el => el instanceof HTMLInputElement && !el.disabled && !el.readOnly && el.getClientRects().length &&
    getComputedStyle(el).visibility === "visible" && getComputedStyle(el).display !== "none" && Number(getComputedStyle(el).opacity) > 0;
  const {formInputs, preflight, connectedForm} = globalThis.__vaultFormPolicy;
  const {protect} = globalThis.__vaultSubmitGuard;
  const {write} = globalThis.__vaultFillExecutor;
  const state = globalThis.__vaultPasswordForm ??= {};
  const form = options.form ?? (document.activeElement instanceof HTMLInputElement ? document.activeElement.form : state.form);
  const generating = operation === "inspect-new-password" || operation === "generate-fill";
  const safe = field => connectedForm(form) && preflight(form, field, {
    requirePost: true, submitter: generating ? null : options.submitter
  });
  if (!safe(document.activeElement)) return {error: "Use a same-site password form."};
  const inputs = formInputs(form).filter(visible);
  const {passwords, targets, usernames} = globalThis.__vaultDetectFields("helpers").passwordForm(inputs);
  if (usernames.length > 1 || passwords.length > 3) return {error: "Choose one account form."};
  if (generating) {
    if (!targets.length || targets.length > 2) return {error: "No new password field."};
    if (operation === "generate-fill") {
      const value = credential?.password;
      if (typeof value !== "string" || value.length < 12 || value.length > 64 || targets.some(el => el.maxLength > 0 && el.maxLength < value.length)) return {error: "This website needs a shorter password. Create it in Vault."};
      const valid = el => el.isConnected && el.form === form && visible(el) && el.type === "password" &&
        el.autocomplete !== "current-password" && safe(el);
      if (!targets.every(valid) || !protect(targets.map(el => [el, value]))) return {error: "The form changed."};
      for (const el of targets) {
        if (!valid(el) || !write(el, value)) return {error: "The form changed."};
      }
      if (targets.some(el => !valid(el) || el.value !== value)) return {error: "The form changed. Check the password fields."};
      state.form = form; return {filled: true};
    }
    state.form = form; return {mode: "new-password"};
  }
  const selected = targets.length ? targets : passwords;
  if (!selected.length || selected.length > 2 || !selected[0].value || selected.some(el => el.value !== selected[0].value)) return {error: "Enter matching password fields first."};
  const username = usernames[0]?.value ?? "", password = selected[0].value;
  if (new TextEncoder().encode(password).length > 4096 || new TextEncoder().encode(username).length > 1024) return {error: "This login is too long."};
  state.form = form;
  return operation === "capture-password" ? {username, password} : {canSave: true};
}
;
(() => {
  globalThis.__vaultPasswordCaptureDispose?.();
  let gesture = 0, inputTimer;
  const send = message => chrome.runtime.sendMessage({...message, documentID: globalThis.__vaultSafariDocument,
    contentVersion: chrome.runtime.getManifest().version}).catch(() => null);
  const intent = event => { if (event.isTrusted && (event.type === "pointerdown" || event.key === "Enter")) gesture = performance.now(); };
  const submit = event => {
    if (!event.isTrusted || performance.now() - gesture > 1500 || !gesture) return;
    gesture = 0;
    const result = globalThis.__vaultPasswordFields("capture-password", location.href, null, {form: event.target, submitter: event.submitter});
    if (!result?.error) send({action: "capture-password", ...result});
  };
  const input = event => {
    if (!event.isTrusted || event.target?.type !== "password") return;
    clearTimeout(inputTimer); inputTimer = setTimeout(() => send({action: "password-tools"}), 150);
  };
  document.addEventListener("input", input, true);
  document.addEventListener("pointerdown", intent, true); document.addEventListener("keydown", intent, true);
  document.addEventListener("submit", submit, true);
  const timers = [200, 800, 1800].map(delay => setTimeout(() => send({action: "resume-save"}), delay));
  globalThis.__vaultPasswordCaptureDispose = () => {
    timers.forEach(clearTimeout); clearTimeout(inputTimer); document.removeEventListener("input", input, true); document.removeEventListener("pointerdown", intent, true);
    document.removeEventListener("keydown", intent, true); document.removeEventListener("submit", submit, true);
  };
})();
