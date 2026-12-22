// Isolated world, Chrome only, in HTTPS frames below the top frame (security-review/64).
// Payment providers draw card fields in their own frames (Stripe Elements, Braintree
// hosted fields, Adyen). This script never draws Vault UI and never reads or sends a
// field value. After the user's own press or Tab into a card field of this frame it
// sends the worker only the field's role and its box in this frame's viewport. The
// picker is drawn by the top frame, where the overlay protections live.
(() => {
  if (window === window.top || location.protocol !== "https:") return;
  let version;
  try { version = chrome.runtime.getManifest().version; } catch { return; }
  const previous = globalThis.__vaultCardFrame;
  if (previous?.version === version && previous.isLive?.()) return;
  previous?.dispose?.();
  let disposed = false, lastTab = null, reported = null;
  const {cardRole} = globalThis.__vaultDetectFields("helpers");
  const role = el => el?.tagName === "INPUT" ? cardRole(el) : null;
  const send = message => {
    try { return chrome.runtime.sendMessage({...message, contentVersion: version}).catch(() => null); }
    catch { if (!disposed) dispose(); return Promise.resolve(null); }
  };
  // Focus inside this document, through open shadow roots, not into child frames.
  function focused() {
    let el = document.activeElement;
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
    return el;
  }
  // As inline.js: align with a drawn wrapper that hugs the input, if there is one.
  function box(el) {
    const own = el.getBoundingClientRect();
    let rect = own;
    for (let node = el.parentElement, depth = 0; node && depth < 3; node = node.parentElement, depth++) {
      const outer = node.getBoundingClientRect(), style = getComputedStyle(node);
      if (outer.height > own.height + 24 || outer.width > own.width + 80 || outer.left > own.left || outer.right < own.right) break;
      const drawn = parseFloat(style.borderLeftWidth) > 0 || style.boxShadow !== "none" ||
        (style.backgroundColor !== "rgba(0, 0, 0, 0)" && style.backgroundColor !== "transparent");
      if (drawn) { rect = outer; break; }
    }
    return {left: rect.left, top: rect.top, width: rect.width, height: rect.height};
  }
  function gesture(el, kind) {
    const fieldRole = role(el);
    if (!fieldRole || disposed || document.visibilityState !== "visible") return;
    reported = el;
    send({action: "frame-card", kind, role: fieldRole, box: box(el)});
  }
  function onPointer(event) {
    if (!event.isTrusted) return;
    const el = event.composedPath()[0];
    if (!role(el) || (reported === el && focused() === el)) return;
    // Report once the press has moved focus here and the parent documents know it.
    reported = el;
    setTimeout(() => { if (focused() === el && document.hasFocus()) gesture(el, "press"); else if (reported === el) reported = null; }, 60);
  }
  function onFocus(event) {
    if (!event.isTrusted) return;
    const el = event.composedPath()[0];
    if (!role(el) || reported === el) return;
    const key = lastTab;
    if (key && Date.now() - key.time <= 1000) {
      // A Tab inside this frame: it must not be cancelled, and focus must stay here.
      setTimeout(() => {
        if (key === lastTab && !key.event.defaultPrevented && focused() === el) gesture(el, "tab");
      }, 0);
      return;
    }
    // Focus that came from elsewhere. The worker accepts it only together with a
    // trusted, uncancelled Tab reported by the frame the focus came from. A script
    // focus() (a provider's element.focus() API) has no such report.
    gesture(el, "focus");
  }
  function onFocusOut() {
    setTimeout(() => { if (focused() !== reported) reported = null; }, 0);
  }
  function onKey(event) {
    if (!event.isTrusted) return;
    if (event.key === "Tab") {
      const key = lastTab = {event, time: Date.now()};
      // Report a Tab whose default action moved focus into a child frame (into) or
      // out of this document. Only that one fact travels, never page data.
      setTimeout(() => {
        if (key.event.defaultPrevented || disposed) return;
        const el = focused();
        if (el && ["IFRAME", "FRAME"].includes(el.tagName)) send({action: "frame-tab", into: true});
        else if (!document.hasFocus()) send({action: "frame-tab", into: false});
      }, 0);
    }
    if (reported && focused() === reported) {
      if (event.key === "Escape") { reported = null; send({action: "frame-close"}); }
      if (event.key === "ArrowDown") send({action: "frame-arrow"});
    }
  }
  function onMessage(message) {
    if (!disposed && message?.action === "vault-frame-reset") reported = null;
  }
  document.addEventListener("pointerdown", onPointer, true);
  document.addEventListener("focusin", onFocus, true);
  document.addEventListener("focusout", onFocusOut, true);
  document.addEventListener("keydown", onKey, true);
  chrome.runtime.onMessage.addListener(onMessage);
  function dispose() {
    disposed = true;
    document.removeEventListener("pointerdown", onPointer, true);
    document.removeEventListener("focusin", onFocus, true);
    document.removeEventListener("focusout", onFocusOut, true);
    document.removeEventListener("keydown", onKey, true);
    try { chrome.runtime.onMessage.removeListener(onMessage); } catch { /* extension reloaded */ }
  }
  globalThis.__vaultCardFrame = {version, dispose, isLive: () => {
    try { return !disposed && Boolean(chrome.runtime.id); } catch { return false; }
  }};
})();
