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
  // The text a person reads around `el`: up to its line's box, so that inline siblings join.
  function lineText(el) {
    const {getComputedStyle} = el.ownerDocument?.defaultView ?? globalThis;
    let box = el;
    while (box.parentElement && getComputedStyle(box).display === "inline") box = box.parentElement;
    return box.innerText ?? box.textContent ?? "";
  }
  // What each displayed text says about the account: true, false, or nothing. Any address is a
  // sign. Another kind of username can be an ordinary word, so it counts only as an element's
  // whole text, and never as a sign of another account.
  function textSigns(el, username) {
    const own = [...(el.childNodes ?? [])].filter(node => node.nodeType === 3).map(node => node.data).join("");
    const whole = normalized(own) === username;
    if (!whole && !own.includes("@")) return [];
    // A contact link names the site's address, not the account.
    if (/^mailto:/i.test(el.closest?.("a[href]")?.getAttribute("href") ?? "")) return [];
    const text = lineText(el), found = addresses(text);
    if (found.length) return found.map(address => address === username);
    const edge = "[\\p{L}\\p{N}_@+\\-]", literal = username.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return whole && new RegExp(`(?<!${edge}|${edge}\\.)${literal}(?!${edge}|\\.${edge})`, "u").test(normalized(text)) ? [true] : [];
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
      signs.push(...textSigns(el, username));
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
    const assignments = targets.map((el, i) => [el, mode === "code"
      ? (targets.length === 1 ? credential.code : credential.code[i])
      : classify(el) === "password" ? credential.password : credential.username]).filter(([, value]) => typeof value === "string");
    if (assignments.some(([el, value]) => keepsText(el, value, selection))) return {error: "The field already contains text. Clear it to choose another login."};
    if (!assignments.length) return {error: "This login does not contain the value this form needs."};
    const splitCode = mode === "code" && targets.length > 1 ? credential.code : undefined;
    return {assignments, splitCode};
  }

  return {inspect, plan, keepsText};
})();
