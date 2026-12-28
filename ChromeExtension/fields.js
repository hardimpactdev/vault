import "./detector.js";
import "./form-policy.js";
import "./submit-guard.js";
import "./card-plan.js";
import "./fill-plan.js";
import "./auto-submit.js";
import "./fill-executor.js";

// Runs in Chrome's isolated world for explicit filling or a selected-account
// continuation bound by the worker to its tab, origin and document.
// Submission is a separate, one-shot document-bound operation.
// No field values or DOM contents are returned to the worker.
export function pageFields(operation, expectedURL, credential, options = {}) {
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
  const outcome = executor.fillLogin(selection, plan, credential, expectedURL, options.submissionToken);
  // From here the account is Vault's pick, also when it equals the text the user typed.
  if (mode === "login" && outcome.filled) globalThis.__vaultInline?.forgetStep1?.();
  return outcome;
}
