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

  function plan(selection, credential, options) {
    const {mode, targets, partial, detection} = selection;
    const {passwords, codeFields, allInputs, classify, cardRole} = detection;
    if (mode === "card") return globalThis.__vaultCardPlan.plan(targets, credential, cardRole, partial);
    if (options.automaticPassword) {
      if (mode !== "login" || passwords.length !== 1 || passwords[0].value || codeFields.length) return {error: "The password form changed. Choose a login."};
      const accountFields = allInputs.filter(el => classify(el, true) === "username");
      if (!accountFields.length || accountFields.some(el => {
        const email = el.type === "email" || /email/i.test(`${el.autocomplete} ${el.name} ${el.id}`);
        const normalize = value => email ? String(value ?? "").trim().toLowerCase() : String(value ?? "").trim();
        return !credential?.username || normalize(el.value) !== normalize(credential.username);
      })) return {error: "This page is for a different account. Choose a login."};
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
