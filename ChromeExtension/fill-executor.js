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
