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
