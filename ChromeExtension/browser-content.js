(() => {
  if (window !== window.top || location.protocol !== "https:") return;
  const version = chrome.runtime.getManifest().version;
  if (globalThis.__vaultBrowserFeatures?.version === version) return;
  globalThis.__vaultBrowserFeatures?.dispose();
  const requests = new Map();
  // One trusted press or key may start one password save and one passkey request.
  // Each purpose uses the gesture once. A sign-in button usually submits its form
  // first and asks for the passkey after fetching options, so the save check must
  // not use up the passkey's gesture (webauthn.io's Authenticate does exactly this).
  let gestureAt = 0;
  const usedGesture = {save: 0, passkey: 0};
  function gesture(event) {
    if (event.isTrusted && document.visibilityState === "visible" &&
        (event.type === "pointerdown" || ["Enter", " "].includes(event.key))) gestureAt = performance.now();
  }
  function consumeGesture(purpose) {
    const valid = gestureAt > 0 && usedGesture[purpose] !== gestureAt &&
      performance.now() - gestureAt < 5000 && document.visibilityState === "visible";
    if (valid) usedGesture[purpose] = gestureAt;
    return valid;
  }
  // Requests without a page gesture open Vault's native panel, which takes focus.
  // One document holds one such offer at a time, and after the page withdraws it
  // or the user dismisses it, the next one waits: 2, 4, 8, 16, then 30 seconds.
  // A real click resets the wait; it never affects a request with a gesture.
  let passiveWaitUntil = 0, passiveEnds = 0, passiveLastEnd = 0;
  const passiveAllowed = () => performance.now() >= passiveWaitUntil;
  function passiveEnded() {
    const now = performance.now();
    if (now - passiveLastEnd > 60000) passiveEnds = 0;
    passiveEnds = Math.min(passiveEnds + 1, 5); passiveLastEnd = now;
    passiveWaitUntil = now + Math.min(30000, 1000 * 2 ** passiveEnds);
  }
  function passiveReset() { passiveWaitUntil = 0; passiveEnds = 0; }
  const send = message => chrome.runtime.sendMessage(message).catch(() => ({}));
  async function onMessage(event) {
    if (event.source !== window || event.origin !== location.origin || !/^[a-f0-9-]{36}$/.test(event.data?.id ?? "")) return;
    const message = event.data;
    if (message.channel === "vault-passkey-offer") { offerPasskey({...message, explicit: false}); return; }
    if (message.channel === "vault-passkey-withdraw") { withdrawOffer(message.id); return; }
    if (message.channel === "vault-passkey-cancel") {
      if (requests.delete(message.id)) send({action: "cancel-passkey", requestID: message.id});
      withdrawOffer(message.id);
      return;
    }
    if (message.channel === "vault-passkey-start") {
      const request = requests.get(message.id);
      if (!request || request.started) return;
      request.started = true;
      if (request.passive) {
        offerPasskey({id: message.id, options: request.options, explicit: true});
        return;
      }
      const result = await send({action: "passkey", requestID: message.id, method: request.method, options: request.options});
      if (requests.delete(message.id)) window.postMessage({channel: "vault-passkey-response", id: message.id,
        status: result.status ?? "cancelled", ...(result.passkey ? {passkey: result.passkey} : {})}, location.origin);
      return;
    }
    if (message.channel !== "vault-passkey-request" || requests.size || !["create", "get"].includes(message.method) ||
        typeof message.options !== "string" || message.options.length > 12000) return;
    const gesture = consumeGesture("passkey");
    if (gesture) passiveReset();
    if (!gesture && message.method !== "get") {
      window.postMessage({channel: "vault-passkey-response", id: message.id, status: "fallback"}, location.origin);
      return;
    }
    // Readiness alone must not open UI: the page may already have timed out to Chrome.
    requests.set(message.id, {method: message.method, options: message.options, started: false, passive: !gesture});
    window.postMessage({channel: "vault-passkey-ready", id: message.id}, location.origin);
  }
  // One native passkey attempt per document. Account names never enter the page.
  let offer = null;
  async function offerPasskey(message) {
    if (typeof message.options !== "string" || message.options.length > 12000) return;
    if (!passiveAllowed() || (offer && !message.explicit)) {
      // A gestureless get() goes to Chrome's own UI; a conditional request keeps running in Chrome.
      if (message.explicit && requests.delete(message.id)) window.postMessage({channel: "vault-passkey-response", id: message.id, status: "fallback"}, location.origin);
      return;
    }
    if (offer) { removeOffer(true); passiveEnded(); }
    const current = offer = {id: message.id, explicit: message.explicit === true};
    const result = await send({action: "passkey-offer", requestID: message.id, options: message.options, explicit: current.explicit});
    if (offer !== current || !/^[a-f0-9-]{36}$/.test(result?.token ?? "")) {
      if (offer === current) {
        offer = null;
        if (current.explicit && requests.delete(current.id)) window.postMessage({channel: "vault-passkey-response", id: current.id,
          status: result?.status === "cancelled" ? "cancelled" : "fallback"}, location.origin);
      }
      if (result?.token) send({action: "close-passkey-offer", token: result.token});
      return;
    }
    current.token = result.token;
  }
  function removeOffer(notify) {
    const current = offer; offer = null;
    if (notify && current) send({action: "close-passkey-offer", token: current.token, requestID: current.id});
  }
  function withdrawOffer(id) { if (offer?.id === id) { removeOffer(true); passiveEnded(); } }
  function onRuntimeMessage(message) {
    if (!offer || message?.requestID !== offer.id) return;
    if (message.action === "passkey-offer-result" && typeof message.passkey === "string") {
      const id = offer.id; requests.delete(id); removeOffer(false); passiveReset();
      window.postMessage({channel: "vault-passkey-response", id, status: "ok", passkey: message.passkey}, location.origin);
    } else if (message.action === "passkey-offer-dismiss") {
      const current = offer; removeOffer(false); passiveEnded();
      if (current.explicit && requests.delete(current.id)) window.postMessage({channel: "vault-passkey-response", id: current.id,
        status: message.status ?? "cancelled"}, location.origin);
    }
  }
  function visible(input) {
    const style = getComputedStyle(input);
    const box = input.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && box.bottom > 0 && box.top < innerHeight &&
      box.right > 0 && box.left < innerWidth && !input.disabled && input.getClientRects().length && style.display !== "none" && style.visibility === "visible" && Number(style.opacity) > 0;
  }
  let lastSubmission = 0;
  function onSubmit(event) {
    // Observe normal user/framework submission; never collect keystrokes.
    // The gesture is checked last, and only for saves, so a submit that carries
    // no password never uses up a click the page's passkey request still needs.
    if (!event.isTrusted || !(event.target instanceof HTMLFormElement) || Date.now() - lastSubmission < 3000) return;
    const form = event.target;
    const {formInputs, preflight} = globalThis.__vaultFormPolicy;
    if (!preflight(form, document.activeElement, {requirePost: true, submitter: event.submitter})) return;
    const fields = formInputs(form).filter(visible);
    const passwords = fields.filter(el => el.type === "password" && el.value);
    const fresh = passwords.filter(el => el.autocomplete === "new-password");
    const selected = fresh.length ? fresh : passwords;
    if (!selected.length || selected.some(el => el.value !== selected[0].value) || selected[0].value.length > 4096) return;
    const users = fields.filter(el => el.type === "email" || /username|user.?name|email/i.test(`${el.autocomplete} ${el.name} ${el.id}`));
    if (users.length !== 1 || !users[0].value || users[0].value.length > 1024) return;
    if (!consumeGesture("save")) return;
    lastSubmission = Date.now();
    send({action: "save-password", username: users[0].value, password: selected[0].value});
  }
  let attached = false;
  function detach() {
    if (!attached) return;
    attached = false;
    gestureAt = 0;
    document.removeEventListener("pointerdown", gesture, true); document.removeEventListener("keydown", gesture, true);
    removeEventListener("message", onMessage); document.removeEventListener("submit", onSubmit, true);
    for (const id of requests.keys()) send({action: "cancel-passkey", requestID: id}); requests.clear();
    chrome.runtime.onMessage.removeListener(onRuntimeMessage);
    removeOffer(true);
  }
  function attach() {
    if (attached) return;
    attached = true;
    document.addEventListener("pointerdown", gesture, true);
    document.addEventListener("keydown", gesture, true);
    addEventListener("message", onMessage);
    document.addEventListener("submit", onSubmit, true);
    chrome.runtime.onMessage.addListener(onRuntimeMessage);
  }
  function dispose() {
    detach();
    removeEventListener("pagehide", detach);
    removeEventListener("pageshow", attach);
  }
  attach();
  addEventListener("pagehide", detach);
  addEventListener("pageshow", attach);
  globalThis.__vaultBrowserFeatures = {version, dispose};
})();
