globalThis.chrome ??= globalThis.browser;
// Isolated world. This script sees form structure only. All account labels live
// in the cross-origin extension frame, never in page text or attributes.
(() => {
  if (window !== window.top || location.protocol !== "https:") return;
  // After the extension reloads, scripts left in open tabs lose their connection to it. They stop
  // quietly; the new copy takes over when the page loads again.
  let version;
  try { version = chrome.runtime.getManifest().version; } catch { return; }
  const previous = globalThis.__vaultInline;
  if (previous?.version === version && previous.isLive?.()) { previous.inspectFocused(); return; }
  previous?.dispose?.();
  let disposed = false, savePanel = false, unlocking = false, generatedField;
  let expectedBox;
  let automaticPending;
  let recoveryField, recoveryAttempts = 0, recoveryTimer;
  let host, root, frame, fixedOrigin, anchor, token, sequence = 0, timer, focusTimer, pickerHeight = 60, side = "below";
  // The login list follows the text typed in its username field. `anchorRole` is what this
  // picker is anchored to; only a username's text ever leaves this script.
  let anchorRole = null, typedWhileOpening = false, filterTimer;
  // The field of the open username picker became the next step's field; see followRole.
  let replacing = false;
  // Counts the user's edits of that field. A pick is made for one edit; see editedSince.
  let edit = 0;
  const filterDelay = 150;
  // A card field inside a payment provider's frame (security-review/64): the anchor is
  // that frame's element here, and frameInner the field's box inside it, measured by
  // the frame and relayed by the worker. Only geometry; never page data.
  let frameInner = null;
  // Card suggestions open only after the user's own pointer press on the field, or
  // a Tab key whose default focus move landed there. A script focus() never opens
  // them (security-review/58).
  let cardGesture = null, lastTab = null;
  const detector = () => globalThis.__vaultDetectFields();
  const {visible, classify, nodeParent} = globalThis.__vaultDetectFields("helpers");
  const kind = el => {
    const role = classify(el);
    if (role === "card") return !globalThis.__vaultSafariDocument && el.tagName === "INPUT" ? "card" : null;
    return role === "code" ? "code" : role === "new-password" ? (globalThis.__vaultSafariDocument ? role : null) : role ? "login" : null;
  };
  // The username of a multi-step login's first step (security-review/70). Only text the user
  // typed and then submitted leaves this script, once, for the step-2 picker.
  // `typed` holds each live username field's text after the last trusted edit. `pending` is a
  // submission that has not visibly moved the page on yet; `pending.cause` is its event until
  // the page's handlers have run.
  let typed = new WeakMap(), pending = null;
  const typedRoots = new Set();
  const pendingLifetime = 10000;
  const stepControls = "a,button,input,select,textarea,summary,[role=button],[role=link]";
  // Also a rendered secret field that is read-only or disabled, which Vault would not fill.
  const secretFields = ({allInputs}) => allInputs.some(el => ["password", "new-password", "code"].includes(classify(el, true)));
  function rememberStep({username, time}) {
    pending = null;
    send({action: "remember-step1-username", username, time});
  }
  function movedOn({field, url}) {
    return location.href !== url || !field.isConnected || !visible(field, true) || secretFields(detector());
  }
  function checkStep() {
    const step = pending;
    if (!step || step.cause) return;
    // A removed field still tells what the page made of the text.
    const changed = step.field.value !== step.value;
    // A page may clear or reuse the field for its next step. Other text is not the user's.
    if (Date.now() >= step.until || (changed && step.field.value)) pending = null;
    else if (movedOn(step)) rememberStep(step);
    else if (changed) pending = null;
  }
  function captureStep(accepts) {
    const fields = detector();
    if (secretFields(fields)) return null;
    const filled = fields.usernames.filter(el => el.value), [field] = filled;
    if (filled.length !== 1 || field.value !== typed.get(field) || !accepts(field, field.form) ||
        !globalThis.__vaultFormPolicy.allowedAction(field) || !field.checkValidity()) return null;
    const username = field.value.trim();
    if (!username || new TextEncoder().encode(username).length > 256) return null;
    const time = Date.now();
    return {field, form: field.form, value: field.value, username, url: location.href, time, until: time + pendingLifetime};
  }
  // Starts or renews the pending step for a submission `accepts` allows, and drops it for any
  // other. `then` runs after the page's handlers, unless a later event took the step over.
  function submitStep(event, accepts, then) {
    const step = pending = captureStep(accepts) ?? (pending && accepts(pending.field, pending.form) ? pending : null);
    if (!step) return;
    step.cause = event;
    setTimeout(() => {
      if (pending !== step || step.cause !== event) return;
      step.cause = null;
      then(step);
    }, 0);
  }
  function awaitTransition(event) {
    checkStep();
    if (event.defaultPrevented) pending = null;
  }
  // The button submits this field: it belongs to the field's form, or it is outside any form
  // and among the submit buttons nearest to the field.
  function submitsField(button, field, form) {
    const {controls, submitScore} = globalThis.__vaultFormPolicy;
    const usable = el => !el.disabled && el.getAttribute("aria-disabled") !== "true" && submitScore(el, visible, location.href) > 0;
    if (!usable(button)) return false;
    if (button.form) return button.form === form;
    for (let scope = nodeParent(field); scope; scope = nodeParent(scope)) {
      const near = controls(scope).filter(usable);
      if (near.length) return near.includes(button);
    }
    return false;
  }
  function postsHere({field, form, value}, submitter) {
    const {connectedForm, destination, formProperty} = globalThis.__vaultFormPolicy;
    if (!connectedForm(form) || field.form !== form || field.value !== value) return false;
    const {action, method, canPost} = destination(form, submitter);
    const target = submitter?.getAttribute("formtarget") ?? formProperty(form, "target") ?? "";
    // canPost also allows React's inert action, which is not a network destination.
    return canPost && method === "post" && new URL(action, location.href).protocol === "https:" &&
      ["", "_self", "_top", "_parent"].includes(target.toLowerCase());
  }
  function onStepInput(event) {
    const el = event.composedPath()[0];
    if (pending?.field === el) { checkStep(); pending = null; }
    if (!event.isTrusted || !el.value || classify(el) !== "username") { typed.delete(el); return; }
    typed.set(el, el.value);
    // A submit event does not leave a shadow root.
    const scope = el.getRootNode?.() ?? document;
    if (scope !== document && !typedRoots.has(scope)) {
      typedRoots.add(scope); scope.addEventListener("submit", onStepSubmit, true);
    }
  }
  function onStepSubmit(event) {
    if (!event.isTrusted) return;
    checkStep();
    submitStep(event, (field, form) => form === event.target, step => {
      if (event.defaultPrevented) return checkStep();
      pending = null;
      if (postsHere(step, event.submitter)) rememberStep(step);
    });
  }
  function onStepClick(event) {
    if (!event.isTrusted) return;
    checkStep();
    const control = event.composedPath().find(el => el.matches?.(stepControls));
    if (!control || control === pending?.field) return;
    submitStep(event, (field, form) => submitsField(control, field, form), () => awaitTransition(event));
  }
  function onStepKey(event) {
    if (!event.isTrusted || event.key !== "Enter" || event.isComposing ||
        event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    checkStep();
    const el = event.composedPath()[0];
    submitStep(event, field => field === el, () => awaitTransition(event));
  }
  // Tells the page's own navigation from the user's: Back and Reload are not a next step, and
  // an address typed in the browser causes no event here.
  function onNavigate(event) {
    if (!event.isTrusted || !pending) return;
    if (["reload", "traverse"].includes(event.navigationType)) { checkStep(); pending = null; return; }
    if (!event.destination.sameDocument) pending.leaving = new URL(event.destination.url).origin === location.origin;
  }
  function endSteps() {
    checkStep();
    if (pending?.leaving && !pending.cause) rememberStep(pending);
    pending = null; typed = new WeakMap();
  }
  const send = message => {
    try {
      return chrome.runtime.sendMessage({...message, contentVersion: version,
        ...(globalThis.__vaultSafariDocument ? {documentID: globalThis.__vaultSafariDocument} : {})}).catch(() => null);
    } catch {
      if (!disposed) dispose();
      return Promise.resolve(null);
    }
  };
  function close(notify = true) {
    sequence++; clearTimeout(focusTimer); clearTimeout(recoveryTimer); clearTimeout(filterTimer);
    pickerHeight = 60; side = "below"; savePanel = false; unlocking = false;
    anchorRole = null; typedWhileOpening = false; replacing = false;
    expectedBox = null;
    host?.remove(); host = root = frame = fixedOrigin = anchor = frameInner = null;
    if (token && notify) send({action: "close-inline", token});
    token = null;
  }
  function geometry() {
    // On iOS, keyboard panning changes client rect coordinates relative to
    // fixed CSS positions. Measure that origin inside our protected root;
    // neither a user-agent guess nor layout-viewport bounds are sufficient.
    const origin = fixedOrigin.getBoundingClientRect();
    const viewport = globalThis.visualViewport;
    return {dx: origin.left, dy: origin.top,
      x: (viewport?.offsetLeft ?? 0) + origin.left,
      y: (viewport?.offsetTop ?? 0) + origin.top,
      width: viewport?.width ?? innerWidth, height: viewport?.height ?? innerHeight};
  }
  // Many sites draw the visible field on a wrapper and inset the real input inside it. Align the
  // picker with that wrapper: the nearest of three ancestors that hugs the input and draws a
  // border, background or shadow.
  function fieldBox(el) {
    if (el === anchor && frameInner) return frameFieldBox(el, frameInner);
    const own = el.getBoundingClientRect();
    let box = own;
    for (let node = el.parentElement, depth = 0; node && depth < 3; node = node.parentElement, depth++) {
      const rect = node.getBoundingClientRect(), style = getComputedStyle(node);
      if (rect.height > own.height + 24 || rect.width > own.width + 80 || rect.left > own.left || rect.right < own.right) break;
      const drawn = parseFloat(style.borderLeftWidth) > 0 || style.boxShadow !== "none" ||
        (style.backgroundColor !== "rgba(0, 0, 0, 0)" && style.backgroundColor !== "transparent");
      if (drawn) { box = rect; break; }
    }
    // A painted wrapper can be shorter than the input it holds (an inline span). The picker
    // has to stay clear of both.
    let left = box.left, top = Math.min(box.top, own.top);
    const height = Math.max(box.top + box.height, own.top + own.height) - top;
    for (let view = el.ownerDocument?.defaultView; view?.frameElement; view = view.frameElement.ownerDocument.defaultView) {
      const frameBox = view.frameElement.getBoundingClientRect();
      left += frameBox.left + view.frameElement.clientLeft; top += frameBox.top + view.frameElement.clientTop;
    }
    return {left, top, width: box.width, height, bottom: top + height};
  }
  // The frame's content box (border and padding off) plus the field's box inside it.
  // A transformed frame scales its content; page zoom does not change CSS pixels.
  function frameFieldBox(el, inner) {
    const rect = el.getBoundingClientRect(), css = getComputedStyle(el);
    const scale = el.offsetWidth > 0 ? rect.width / el.offsetWidth : 1;
    const left = rect.left + (el.clientLeft + (parseFloat(css.paddingLeft) || 0) + inner.left) * scale;
    const top = rect.top + (el.clientTop + (parseFloat(css.paddingTop) || 0) + inner.top) * scale;
    return {left, top, width: inner.width * scale, height: inner.height * scale, bottom: top + inner.height * scale};
  }
  function position() {
    if (!frame || (!anchor && !savePanel)) return;
    if (!savePanel && (!anchor.isConnected || !visible(anchor))) return close();
    const viewport = geometry();
    const box = savePanel ? {left: viewport.x + viewport.width - 428, top: viewport.y + 12, bottom: viewport.y + 12, width: 360} : fieldBox(anchor);
    const {x, y, dx, dy, width: visibleWidth, height: visibleHeight} = viewport;
    const width = Math.min(Math.max(280, box.width), 420, visibleWidth - 16);
    // The visible space on each side of the field. The picker takes what its rows need of
    // one side and never covers the field. It stays on its side while the rows fit there,
    // so a list that shrinks while the user types does not jump across the field.
    const start = Math.max(y + 8, box.bottom + 6), end = Math.min(y + visibleHeight - 8, box.top - 6);
    const space = {below: Math.max(0, y + visibleHeight - 8 - start), above: Math.max(0, end - y - 8)};
    if (space[side] < pickerHeight) {
      const other = side === "below" ? "above" : "below";
      if (space[other] >= pickerHeight || space[other] > space[side]) side = other;
    }
    const height = Math.min(pickerHeight, space[side]);
    const top = side === "below" ? start : end - height;
    const left = Math.max(x + 8, Math.min(box.left, x + visibleWidth - width - 8));
    expectedBox = {left: left - dx, top: top - dy, width, height};
    for (const [key, value] of Object.entries(expectedBox)) {
      if (host.style[key] !== `${value}px`) host.style.setProperty(key, `${value}px`, "important");
    }
  }
  // `attempted`: the automatic fill for this field was just refused; do not ask again.
  async function show(el, feedback, saveToken, attempted = false) {
    // The step-2 list this may open follows the username. A submission whose handlers are
    // still running is judged first.
    checkStep();
    if (pending?.cause) await new Promise(resolve => setTimeout(resolve, 0));
    const mode = saveToken ? "save" : kind(el);
    if (disposed || document.visibilityState !== "visible" || !mode || (anchor === el && !replacing && !feedback && !saveToken)) return;
    if (mode === "card" && cardGesture !== el) return;
    if (!attempted && !feedback && mode !== "save" && !el.value && (mode === "code" || (mode === "login" && classify(el) === "password"))) {
      const result = await automaticFill(mode);
      if (disposed || result?.filled || el.value) { if (replacing && anchor === el) close(); return; }
    }
    if (unlocking || (anchor === el && !replacing && !feedback && !saveToken)) return;
    const role = mode !== "login" ? null : classify(el) === "username" ? "username" : "password";
    // The worker ends the picker it replaces, after it has seen this request.
    const replaces = replacing && anchor === el ? token : null;
    if (!replaces) close();
    const opening = saveToken ? {token: saveToken} : send({action: "open-inline", mode, ...(role ? {field: role} : {}),
      ...(role === "username" ? {query: el.value, edit} : {}), ...(replaces ? {replaces} : {}), ...(feedback ? {feedback} : {})});
    if (replaces) close(false);
    const current = ++sequence;
    anchor = el; anchorRole = role;
    const reply = await opening;
    if (current !== sequence || !reply?.token || (!saveToken && !el.isConnected)) {
      if (reply?.token) send({action: "close-inline", token: reply.token});
      if (current === sequence) anchor = null;
      return;
    }
    anchor = el; token = reply.token; savePanel = Boolean(saveToken);
    mount(mode);
    if (typedWhileOpening) followText();
  }
  // The rows on screen belong to the old text. Withdraw them now, before the pause that
  // spares the native host a request per key, so a click in between cannot pick one.
  function followText() {
    send({action: "invalidate-inline", token, edit});
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => {
      // The page can turn the field into a password or card field at any time.
      if (!anchor?.isConnected || classify(anchor) !== "username") return close();
      send({action: "filter-inline", token, edit, query: anchor.value});
    }, filterDelay);
  }
  // A single-page login can turn its focused username field into the password or code field.
  // Withdraw the username rows at once and open the picker for what the field is now.
  function followRole() {
    if (replacing || unlocking || !anchor || anchorRole !== "username" || classify(anchor, true) === "username") return;
    const mode = kind(anchor);
    if (!mode || mode === "card" || anchor.value) return close();
    replacing = true; clearTimeout(filterTimer); edit++;
    if (token) send({action: "invalidate-inline", token, edit});
    show(anchor);
  }
  function onInput(event) {
    if (!event.isTrusted || anchorRole !== "username" || event.composedPath()[0] !== anchor) return;
    edit++;
    if (classify(anchor) !== "username") return close();
    if (token) followText(); else typedWhileOpening = true;
  }
  function mount(mode) {
    frame = document.createElement("iframe");
    const label = mode === "card" ? "Vault card suggestions" : "Vault password suggestions";
    frame.title = label;
    frame.src = chrome.runtime.getURL(`picker.html#${token}`);
    frame.setAttribute("aria-label", label);
    Object.assign(frame.style, {position: "fixed", border: "0", borderRadius: "14px", zIndex: "2147483647", boxShadow: "0 8px 32px #0004", colorScheme: "light dark"});
    // The closed root hides the frame URL/token and its styles from page JS.
    // The popover top layer escapes page stacking contexts and ancestor clipping.
    host = document.createElement("div");
    host.setAttribute("popover", "manual");
    host.style.cssText = "all:initial!important;position:fixed!important;margin:0!important;padding:0!important;border:0!important;opacity:1!important;visibility:visible!important;display:block!important;transform:none!important;filter:none!important;clip-path:none!important;pointer-events:auto!important;z-index:2147483647!important;";
    root = host.attachShadow({mode: "closed"});
    fixedOrigin = document.createElement("span");
    fixedOrigin.style.cssText = "all:initial;position:fixed;left:0;top:0;width:0;height:0;margin:0;padding:0;border:0;visibility:hidden;pointer-events:none";
    root.append(fixedOrigin);
    frame.style.cssText = "display:block;width:100%;height:100%;border:0;border-radius:14px;opacity:1;visibility:visible;pointer-events:auto;box-shadow:0 8px 32px #0004;color-scheme:light dark";
    root.append(frame); document.documentElement.append(host); host.showPopover(); position();
  }
  // Focused element of this document through open shadow roots, not into frames.
  function focusedHere() {
    let el = document.activeElement;
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
    return el;
  }
  // The worker opens this after it checked the user's press or Tab inside the frame.
  // The anchor is the frame element that holds the focus, on the path to the field;
  // it must be visible.
  function showFrame(inner, frameToken, child) {
    if (disposed || document.visibilityState !== "visible" || globalThis.__vaultSafariDocument) return false;
    if (![inner?.left, inner?.top, inner?.width, inner?.height].every(Number.isFinite) || inner.width <= 0 || inner.height <= 0) return false;
    const focusedFrame = focusedHere();
    if (!focusedFrame || !["IFRAME", "FRAME"].includes(focusedFrame.tagName)) return false;
    // The frame element by the child frame's own name or address; the focused one if
    // that is not unique (activeElement can lag behind a press between two frames).
    const frames = [...document.querySelectorAll("iframe,frame")];
    const byName = child?.name ? frames.filter(el => el.name === child.name) : [];
    const bySource = typeof child?.url === "string" ? frames.filter(el => el.src === child.url) : [];
    const el = byName.length === 1 ? byName[0] : bySource.length === 1 ? bySource[0] : focusedFrame;
    if (!visible(el, true)) return false;
    close();
    sequence++;
    anchor = el; frameInner = {left: inner.left, top: inner.top, width: inner.width, height: inner.height};
    token = frameToken; savePanel = false;
    mount("card");
    return true;
  }
  function reportFrameTab(event) {
    // Chrome only. A trusted Tab whose default action moved focus into a frame: the
    // worker pairs this with the focus that frame reports (security-review/64).
    if (globalThis.__vaultSafariDocument) return;
    // Focus reaches a frame in another process a moment after the key event.
    let tries = 0;
    const check = () => {
      if (event.defaultPrevented || disposed) return;
      const el = focusedHere();
      if (el && ["IFRAME", "FRAME"].includes(el.tagName)) send({action: "frame-tab", into: true});
      else if (++tries < 7 && (!el || el === document.body || el === document.documentElement)) setTimeout(check, 50);
    };
    setTimeout(check, 0);
  }
  function onFocus(event) {
    if (!event.isTrusted || unlocking) return;
    const el = event.composedPath()[0];
    if (el === host || el === frame) return;
    if (el !== recoveryField) { recoveryField = el; recoveryAttempts = 0; }
    if (el === generatedField) return;
    if (el !== cardGesture) cardGesture = null;
    const role = kind(el);
    if (role === "card" && cardGesture !== el) {
      // Keyboard focus: the trusted Tab must not be cancelled and focus must stay
      // here after the key's default action. Checked after the key event ends.
      const key = lastTab;
      if (!key || Date.now() - key.time > 1000) return;
      setTimeout(() => {
        if (key !== lastTab || key.event.defaultPrevented || focusedInput() !== el) return;
        cardGesture = el; show(el);
      }, 0);
      return;
    }
    if (role) show(el); else close();
  }
  function onFocusOut() {
    if (savePanel || unlocking) return;
    clearTimeout(focusTimer);
    // relatedTarget is null for cross-origin frames. Wait until activeElement
    // becomes the iframe before deciding whether the user left this control.
    focusTimer = setTimeout(() => {
      const focused = focusedInput();
      if (focused !== anchor && focused !== host) close();
    }, 0);
  }
  function onPointer(event) {
    if (!event.isTrusted) return;
    const el = event.composedPath()[0];
    generatedField = null;
    cardGesture = kind(el) === "card" ? el : null;
    if (kind(el)) { recoveryField = el; recoveryAttempts = 0; }
    if (kind(el)) show(el); else if (el !== host && el !== frame) close();
  }
  function onKey(event) {
    if (event.isTrusted && event.key === "Tab") { lastTab = {event, time: Date.now()}; reportFrameTab(event); }
    if (event.key === "Escape") close();
    if (event.isTrusted && event.key === "ArrowDown" && frame && focusedInput() === anchor) {
      event.preventDefault(); frame.focus();
    }
  }
  function onPageHide() { endSteps(); close(); }
  function onPickerMessage(event) {
    // Only the current protected extension frame can resize/reconnect itself.
    // No token, account label, or credential travels through page messages.
    let url;
    try { url = new URL(chrome.runtime.getURL("")); } catch { dispose(); return; }
    if (!event.isTrusted || !frame || event.source !== frame.contentWindow ||
        event.origin !== `${url.protocol}//${url.host}`) return;
    const message = event.data;
    // Rows and lock state resize through the extension worker only. The
    // disconnect notice carries the height of its fixed text.
    if (message?.action === "vault-picker-disconnected" && Number.isFinite(message.height)) {
      pickerHeight = Math.max(40, message.height); position();
    }
    if (!["vault-picker-disconnected", "vault-picker-retry"].includes(message?.action) || !intact()) return;
    if (focusedInput() !== anchor && focusedInput() !== host) return;
    const automatic = message.action === "vault-picker-disconnected";
    const delays = [500, 1500, 4000, 10000, 30000];
    if (automatic && recoveryAttempts >= delays.length) return;
    clearTimeout(recoveryTimer);
    const delay = automatic ? delays[recoveryAttempts++] : 0;
    recoveryTimer = setTimeout(() => {
      if (!intact() || (focusedInput() !== anchor && focusedInput() !== host)) return;
      if (savePanel) { send({action: "resume-save"}); return; }
      const field = anchor;
      close(); recoveryField = field;
      field.focus({preventScroll: true});
      show(field, "Reconnecting…");
    }, delay);
  }
  // Only top-layer content can paint over the picker's popover. Another open
  // popover or modal dialog that overlaps it, a fullscreen element, or a running
  // view transition counts as covering it. Open shadow roots are searched on a
  // full check; closed ones cannot be (Chrome's picker also checks occlusion).
  function overlapping(el, box) {
    if (el === host) return false;
    const other = el.getBoundingClientRect?.();
    return !other || (other.left < box.right && other.right > box.left && other.top < box.bottom && other.bottom > box.top);
  }
  function topLayerCovers(box, deep) {
    const query = (scope, selector) => { try { return [...(scope.querySelectorAll?.(selector) ?? [])]; } catch { return []; } };
    const scopes = [document];
    if (deep) for (const el of query(document, "*")) if (el.shadowRoot) scopes.push(el.shadowRoot);
    for (let i = 1; deep && i < scopes.length && i < 500; i++) {
      for (const el of query(scopes[i], "*")) if (el.shadowRoot) scopes.push(el.shadowRoot);
    }
    for (const scope of scopes) {
      if (query(scope, ":popover-open").some(el => overlapping(el, box))) return true;
      if (query(scope, "dialog[open]").some(el => { try { return el.matches(":modal"); } catch { return false; } })) return true;
    }
    if (document.fullscreenElement || document.webkitFullscreenElement) return true;
    try { if (document.documentElement.matches(":active-view-transition")) return true; } catch { /* unsupported */ }
    return false;
  }
  function intact(deep = false) {
    if (!host?.isConnected || !frame?.isConnected || !host.matches(":popover-open") ||
        document.visibilityState !== "visible") return false;
    const style = getComputedStyle(host), box = host.getBoundingClientRect();
    const viewport = geometry();
    if (!expectedBox || Object.entries(expectedBox).some(([key, value]) =>
      Math.abs(parseFloat(style[key]) - value) > 1 || !Number.isFinite(parseFloat(style[key])) ||
      Math.abs(box[key] - value - (key === "left" ? viewport.dx : key === "top" ? viewport.dy : 0)) > 1)) return false;
    if (style.opacity !== "1" || style.visibility !== "visible" || style.display === "none" ||
        style.transform !== "none" || style.filter !== "none" || style.clipPath !== "none" ||
        style.position !== "fixed" || style.pointerEvents !== "auto" || box.width < 100 || box.height < 30 ||
        box.left < viewport.x || box.top < viewport.y ||
        box.right > viewport.x + viewport.width || box.bottom > viewport.y + viewport.height) return false;
    for (const [x, y] of [[box.left + 2, box.top + 2], [box.right - 2, box.bottom - 2],
        [box.left + box.width / 2, box.top + box.height / 2]]) {
      if (document.elementFromPoint(x, y) !== host) return false;
    }
    if (topLayerCovers(box, deep)) return false;
    for (let node = host.parentElement; node; node = node.parentElement) {
      const parent = getComputedStyle(node);
      if (parent.opacity !== "1" || parent.visibility !== "visible" || parent.filter !== "none") return false;
    }
    return true;
  }
  function onMessage(message, sender, reply) {
    if (disposed) return;
    if (message?.documentID && message.documentID !== globalThis.__vaultSafariDocument) return;
    if (message?.action === "show-save" && globalThis.__vaultSafariDocument && typeof message.token === "string") {
      show(null, null, message.token); reply({shown: true}); return;
    }
    if (message?.action === "open-frame-inline" && typeof message.token === "string") {
      reply({shown: showFrame(message.box, message.token, message.child)}); return;
    }
    if (message?.action === "focus-inline" && message.token === token && frameInner && frame) { frame.focus(); return; }
    // The native unlock panel temporarily owns focus. Explicit dismissal,
    // navigation and frame integrity checks still close the picker.
    if (message?.action === "inline-unlock" && token && message.token === token) {
      unlocking = message.active === true;
      if (unlocking) clearTimeout(focusTimer); else followRole();
      return;
    }
    if (message?.action === "verify-inline") {
      reply({visible: message.token === token && intact(true)}); return;
    }
    if (message?.action === "inspect-code") inspectCode();
    if (message?.action === "show-feedback" && typeof message.message === "string") {
      const field = detector().inputs.find(el => kind(el) === "code") ?? detector().passwords[0] ?? focusedInput();
      show(field, message.message);
    }
    if (message?.action === "resize-inline" && message.token === token && Number.isFinite(message.height)) {
      pickerHeight = Math.max(40, message.height); position();
    }
    if (message?.action === "dismiss-inline" && message.token === token) {
      if (message.generated) generatedField = anchor;
      close(false);
    }
  }
  document.addEventListener("focusin", onFocus, true);
  document.addEventListener("focusout", onFocusOut, true);
  document.addEventListener("pointerdown", onPointer, true);
  document.addEventListener("keydown", onKey, true);
  document.addEventListener("input", onInput, true);
  addEventListener("scroll", position, true); addEventListener("resize", position);
  globalThis.visualViewport?.addEventListener("resize", position);
  globalThis.visualViewport?.addEventListener("scroll", position);
  addEventListener("pagehide", onPageHide);
  addEventListener("message", onPickerMessage);
  const stepEvents = {input: onStepInput, submit: onStepSubmit, click: onStepClick, keydown: onStepKey};
  for (const [name, listener] of Object.entries(stepEvents)) addEventListener(name, listener, true);
  globalThis.navigation?.addEventListener("navigate", onNavigate);
  globalThis.navigation?.addEventListener("currententrychange", checkStep);
  chrome.runtime.onMessage.addListener(onMessage);
  function automaticFill(mode) {
    if (automaticPending && automaticPending.mode !== mode) return Promise.resolve(null);
    if (!automaticPending) {
      const promise = send({action: mode === "code" ? "automatic-code" : "automatic-login"})
        .finally(() => { automaticPending = null; });
      automaticPending = {mode, promise};
    }
    return automaticPending.promise;
  }
  const attemptedFields = new WeakSet();
  const observedRoots = new Set();
  let route = location.href;
  function focusedInput() {
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement || focused?.contentDocument?.activeElement) {
      focused = focused.shadowRoot?.activeElement ?? focused.contentDocument.activeElement;
    }
    return focused;
  }
  async function inspectCode() {
    checkStep(); followRole();
    if (disposed || unlocking || document.visibilityState !== "visible") return;
    const fields = detector();
    for (const scope of fields.roots) {
      if (observedRoots.has(scope)) continue;
      observedRoots.add(scope);
      observer.observe(scope, {subtree: true, childList: true, attributes: true,
        attributeFilter: ["autocomplete", "type", "name", "id", "aria-label", "aria-labelledby", "placeholder", "hidden", "style", "class", "disabled", "readonly", "popover"]});
      if (scope !== document && scope.nodeType === 9) {
        scope.addEventListener("focusin", onFocus, true);
        scope.addEventListener("focusout", onFocusOut, true);
        scope.addEventListener("pointerdown", onPointer, true);
        scope.addEventListener("keydown", onKey, true);
        scope.addEventListener("input", onInput, true);
      }
    }
    const field = fields.codeTargets.find(el => !el.value) ?? fields.passwords.find(el => !el.value);
    if (field && !attemptedFields.has(field)) {
      const mode = fields.codeTargets.includes(field) ? "code" : "login";
      const result = await automaticFill(mode);
      if (result && "filled" in result) attemptedFields.add(field);
      if (!disposed && result?.filled === false && field.isConnected && !field.value) show(field, undefined, undefined, true);
    }
    const focused = focusedInput();
    if (!disposed && focused && !focused.value && kind(focused)) show(focused);
  }
  const observer = new MutationObserver(() => { checkStep(); followRole(); if (host && !intact()) close(); clearTimeout(timer); timer = setTimeout(inspectCode, 180); });
  const routeTimer = setInterval(() => {
    // Focus went back to this document (not a frame, not the picker): close the frame's picker.
    if (frameInner && focusedHere() !== host && !["IFRAME", "FRAME"].includes(focusedHere()?.tagName)) close();
    if (location.href !== route) { route = location.href; close(); inspectCode(); }
    else inspectCode();
  }, 1000);
  addEventListener("popstate", inspectCode); addEventListener("hashchange", inspectCode);
  function inspectFocused() {
    if (disposed) return;
    inspectCode();
  }
  function dispose() {
    pending = null; typed = new WeakMap();
    disposed = true; close(); clearTimeout(timer); clearInterval(routeTimer); observer.disconnect();
    removeEventListener("popstate", inspectCode); removeEventListener("hashchange", inspectCode);
    for (const scope of observedRoots) if (scope !== document && scope.nodeType === 9) {
      scope.removeEventListener("focusin", onFocus, true); scope.removeEventListener("focusout", onFocusOut, true);
      scope.removeEventListener("pointerdown", onPointer, true); scope.removeEventListener("keydown", onKey, true);
      scope.removeEventListener("input", onInput, true);
    }
    observedRoots.clear();
    document.removeEventListener("focusin", onFocus, true);
    document.removeEventListener("focusout", onFocusOut, true);
    document.removeEventListener("pointerdown", onPointer, true);
    document.removeEventListener("keydown", onKey, true);
    document.removeEventListener("input", onInput, true);
    removeEventListener("scroll", position, true); removeEventListener("resize", position);
    globalThis.visualViewport?.removeEventListener("resize", position);
    globalThis.visualViewport?.removeEventListener("scroll", position);
    for (const [name, listener] of Object.entries(stepEvents)) removeEventListener(name, listener, true);
    for (const scope of typedRoots) scope.removeEventListener("submit", onStepSubmit, true);
    typedRoots.clear();
    globalThis.navigation?.removeEventListener("navigate", onNavigate);
    globalThis.navigation?.removeEventListener("currententrychange", checkStep);
    removeEventListener("pagehide", onPageHide);
    removeEventListener("message", onPickerMessage);
    chrome.runtime.onMessage.removeListener(onMessage);
  }
  // The frame element under the open card picker, for the top part of a frame fill.
  const frameAnchor = expected => (frameInner && token && expected === token && anchor?.isConnected ? anchor : null);
  // The login field under the open picker, for a pick made in that picker.
  const loginAnchor = expected => (token && expected === token && !frameInner && anchor?.isConnected ? anchor : null);
  // Whether a pick is obsolete: its picker is gone, or the user edited the field after the
  // rows it was made from. The fill asks this in the same step that writes, so an edit whose
  // message is still on its way to the worker counts too.
  const editedSince = (expected, picked) => !token || expected !== token || picked !== edit;
  // Vault filled this field, maybe with the very text the user typed: it is a pick now.
  const filledByVault = el => { typed.delete(el); if (pending?.field === el) pending = null; };
  globalThis.__vaultInline = {version, dispose, filledByVault, inspectFocused, frameAnchor, loginAnchor, editedSince, isLive: () => {
    try { return !disposed && Boolean(chrome.runtime.id); } catch { return false; }
  }};
  inspectFocused();
})();
