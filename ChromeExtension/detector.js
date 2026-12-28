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
  // `account`: true also accepts a field the user cannot edit; "rendered" accepts every field
  // the user can see, whatever the page says about it, and no other.
  function visible(el, account = false) {
    if (account === "rendered") return rendered(el);
    return Boolean(el?.getClientRects) && (account || !(el.disabled || el.readOnly)) &&
      attr(el, "aria-hidden") !== "true" && shown(el);
  }
  function shown(el) {
    if (el.type === "hidden" || !el.getClientRects().length) return false;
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
  // Not tiny (1px "sr-only"), clipped away, or placed outside the page (left:-9999px).
  function placed(el) {
    const box = el.getBoundingClientRect?.();
    if (!box) return true;
    if (box.width < 4 || box.height < 4) return false;
    const view = el.ownerDocument?.defaultView ?? globalThis, page = el.ownerDocument?.documentElement;
    const x = view.scrollX ?? 0, y = view.scrollY ?? 0;
    if (box.right + x <= 0 || box.bottom + y <= 0) return false;
    const width = Math.max(page?.scrollWidth ?? 0, view.innerWidth ?? 0), height = Math.max(page?.scrollHeight ?? 0, view.innerHeight ?? 0);
    if ((width && box.left + x >= width) || (height && box.top + y >= height)) return false;
    const css = (view.getComputedStyle ?? globalThis.getComputedStyle)?.(el);
    return !(css && /^inset\(\s*50%|^rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(`${css.clipPath ?? ""}${css.clip ?? ""}`.replace(/^none/, "")));
  }
  function rendered(el) {
    if (!el?.getClientRects || !shown(el) || !placed(el)) return false;
    // A collapsed section or the next slide of a form: an ancestor cuts the field off.
    let {left, top, right, bottom} = el.getBoundingClientRect?.() ?? {};
    for (let node = nodeParent(el); node; node = nodeParent(node)) {
      if (["BODY", "HTML"].includes(node.tagName)) break; // The page itself scrolls.
      const css = style(node), cuts = value => ["hidden", "clip"].includes(value);
      if (["inline", "contents"].includes(css.display) || !(cuts(css.overflowX) || cuts(css.overflowY))) continue;
      const box = node.getBoundingClientRect();
      if (cuts(css.overflowX)) { left = Math.max(left, box.left); right = Math.min(right, box.right); }
      if (cuts(css.overflowY)) { top = Math.max(top, box.top); bottom = Math.min(bottom, box.bottom); }
      if (right - left < 4 || bottom - top < 4) return false;
    }
    return true;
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
  if (root === "helpers") return {classify, visible, placed, cardRole, passwordForm, codeBox, unrelatedField, nodeParent, nodeContains};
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
  return {roots, allInputs, inputs, passwords, usernames, codeFields, codeTargets, cardFields, cardForms, classify, visible, cardRole};
};
