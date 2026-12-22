// Safari isolated world only. Called again immediately before filling/capturing.
// Passwords are read on explicit Save or a trusted submit, never on keystrokes.
export function passwordFields(operation, expectedURL, credential = null, options = {}) {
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
