// One short-lived submission permission per document. A redraw can be safe
// to fill without inheriting permission to submit.
globalThis.__vaultAutoSubmit = (() => {
  const {formProperty, formControls, controls, queryAll, listen, unlisten,
    destination, allowedAction} = globalThis.__vaultFormPolicy;

  const label = button => `${button.textContent ?? ""} ${button.value ?? ""} ${button.getAttribute("aria-label") ?? ""}`.toLowerCase();
  // A control beside the login that leads somewhere else.
  const decoy = button => /forgot|sign\s*up|register|create\s+account|use\s+another|another\s+method|\bsso\b|single.sign.on|social|(?:sign\s*in|log\s*in|continue)\s+with(?!\s+e?mail\b)/.test(label(button));

  function submissionPlan(targets, detection, expectedURL) {
    const {inputs, classify, visible} = detection;
    const {nodeContains, nodeParent: parent} = globalThis.__vaultDetectFields("helpers");
    if (inputs.some(el => classify(el) === "new-password") || targets.some(el => !el.isConnected)) return null;
    const form = targets[0]?.form ?? null;
    if (targets.some(el => (el.form ?? null) !== form)) return null;
    const score = button => {
      if (!visible(button, true) || button.getAttribute("aria-hidden") === "true" || decoy(button)) return 0;
      if (button.hasAttribute?.("href")) {
        try {
          const destination = new URL(button.getAttribute("href"), expectedURL), page = new URL(expectedURL);
          if (destination.origin !== page.origin || destination.pathname !== page.pathname || destination.search !== page.search) return 0;
        }
        catch { return 0; }
      }
      return (["submit", "image"].includes(button.type) ? 20 : 0) +
        (/\b(sign\s*in|log\s*in|continue|next|verify|submit|inloggen|anmelden)\b/.test(label(button)) ? 10 : 0);
    };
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

  return {observe, handled, arm, submit, submissionPlan, decoy};
})();
