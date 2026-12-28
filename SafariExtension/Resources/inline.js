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
  // Counts the user's edits of that field. A pick is made for one edit; see editedSince.
  let edit = 0;
  const filterDelay = 150;
  // Step 1 of a login (security-review/70). `trustedValues` holds the text the user last typed
  // in each username field. `step1` is a submission the user started, until the page submits its
  // form or moves on. Both stay here; only a submitted username is sent, once.
  let trustedValues = new WeakMap(), typedUsername = false, step1 = null, step1Timer;
  const step1Window = 10000, step1Lifetime = 300000, step1Pause = 50, maxUsernameBytes = 256;
  const passiveKeys = ["Enter", "Shift", "Control", "Alt", "AltGraph", "Meta", "CapsLock"];
  // A card field inside a payment provider's frame (security-review/64): the anchor is
  // that frame's element here, and frameInner the field's box inside it, measured by
  // the frame and relayed by the worker. Only geometry; never page data.
  let frameInner = null;
  // Card suggestions open only after the user's own pointer press on the field, or
  // a Tab key whose default focus move landed there. A script focus() never opens
  // them (security-review/58).
  let cardGesture = null, lastTab = null;
  const detector = () => globalThis.__vaultDetectFields();
  const {visible, classify} = globalThis.__vaultDetectFields("helpers");
  const kind = el => {
    const role = classify(el);
    if (role === "card") return !globalThis.__vaultSafariDocument && el.tagName === "INPUT" ? "card" : null;
    return role === "code" ? "code" : role === "new-password" ? (globalThis.__vaultSafariDocument ? role : null) : role ? "login" : null;
  };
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
    anchorRole = null; typedWhileOpening = false;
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
  async function show(el, feedback, saveToken) {
    if (step1) {
      if (el && asksSecret(el)) step1.opening = el;
      await step1Decided();
    }
    const mode = saveToken ? "save" : kind(el);
    if (disposed || document.visibilityState !== "visible" || !mode || (anchor === el && !feedback && !saveToken)) return;
    if (mode === "card" && cardGesture !== el) return;
    if (!feedback && mode !== "save" && !el.value && (mode === "code" || (mode === "login" && classify(el) === "password"))) {
      const result = await automaticFill(mode);
      if (disposed || result?.filled || el.value) return;
    }
    if (unlocking || (anchor === el && !feedback && !saveToken)) return;
    close();
    const current = ++sequence;
    anchor = el;
    if (mode === "login") anchorRole = classify(el) === "username" ? "username" : "password";
    const reply = saveToken ? {token: saveToken} : await send({action: "open-inline", mode, ...(anchorRole ? {field: anchorRole} : {}),
      ...(anchorRole === "username" ? {query: el.value, edit} : {}), ...(feedback ? {feedback} : {})});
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
  function discardStep1() {
    clearTimeout(step1Timer); clearTimeout(step1?.pausing);
    // Ends the listeners in every window, also in a frame that has left this origin since.
    step1?.listening.abort(); step1 = null;
  }
  function forgetStep1() { discardStep1(); trustedValues = new WeakMap(); typedUsername = false; }
  function trackTyped(event) {
    const el = event.composedPath()[0];
    // Typing on, or a script that puts other text in the field, ends a submission in progress.
    // A page may clear the field while it moves on. Keys that the user presses while the next
    // page loads change nothing about what was submitted, if that page comes.
    if (step1?.el === el && event.isTrusted && nextPage(step1)) step1.edited = true;
    else if (step1?.el === el && (event.isTrusted || (el.value && el.value !== step1.value))) discardStep1();
    if (!event.isTrusted || el.tagName !== "INPUT" || !el.value || classify(el) !== "username") { trustedValues.delete(el); return; }
    trustedValues.set(el, el.value); typedUsername = true;
  }
  const asksSecret = (el, how) => ["password", "new-password", "code"].includes(classify(el, how));
  // On screen counts, also while the page keeps the field disabled, read-only or aria-hidden.
  const secretField = el => visible(el, "rendered") && (el.type === "password" || asksSecret(el, "rendered"));
  // The username of a page that asks for nothing else, while it is exactly what the user typed.
  function typedStep1() {
    const policy = globalThis.__vaultFormPolicy;
    if (!typedUsername || !policy || !globalThis.__vaultAutoSubmit) return null;
    const fields = detector();
    if (fields.allInputs.some(secretField)) return null;
    const filled = fields.usernames.filter(el => el.value), el = filled[0];
    if (filled.length !== 1 || el.value !== trustedValues.get(el) || !el.checkValidity() || !policy.allowedAction(el)) return null;
    const username = el.value.trim();
    if (!username || new TextEncoder().encode(username).length > maxUsernameBytes) return null;
    return {el, value: el.value, username, fields, roots: fields.roots};
  }
  // The user goes on with something else, or the time is up. While the username is still there,
  // the attempt came to nothing. A page where it is gone can be busy and send the form by GET,
  // or ask for the password much later, so that attempt stays open.
  // While the page's next page loads, only that decides.
  function endStep1() { if (step1 && !nextPage(step1) && !step1Passed(step1)) discardStep1(); }
  function armStep1(typed, how = {}) {
    discardStep1();
    if (!typed) return;
    const {el, value, username, roots} = typed, win = el.ownerDocument?.defaultView ?? globalThis;
    step1 = {el, value, username, roots, form: el.form, win, watched: new Set(), listening: new AbortController(), moves: [], changes: [], ...how};
    const {signal} = step1.listening, {changes, form} = step1;
    if (form) {
      const seen = step1.formObserver = new MutationObserver(records => changes.push(...records));
      seen.observe(form, {attributes: true, attributeFilter: ["method", "target"], attributeOldValue: true});
      signal.addEventListener("abort", () => seen.disconnect());
    }
    step1Timer = setTimeout(() => {
      endStep1();
      if (step1) step1Timer = setTimeout(discardStep1, step1Lifetime - step1Window);
    }, step1Window);
    // Every window that can report a navigation. A blank frame has no entry and reports none.
    for (const source of sameOriginWindows(roots)) {
      if (!source.navigation?.currentEntry) continue;
      source.navigation.addEventListener("navigate", event => onNavigate(event, source), {signal});
      // Only a navigation within the document ends here: the page made a new route of it.
      source.navigation.addEventListener("navigatesuccess", () => { if (step1.next?.latest && step1.next.source === source) step1.next = null; }, {signal});
      step1.watched.add(source);
    }
    for (const source of new Set([globalThis, win])) {
      source.addEventListener("beforeunload", () => onBeforeUnload(source), {signal});
    }
    // This page's own is in onPageHide. A frame that a script removes is no page that moves on.
    if (win !== globalThis) win.addEventListener("pagehide", () => { if (step1.next) leaveStep1(); }, {signal});
  }
  function sendStep1() {
    const {username} = step1;
    discardStep1();
    send({action: "remember-step1-username", username});
  }
  // Whether the username's page moved on: "asks" for a password or code, or the username is
  // "gone". It showed no secret field when this began. What another frame shows says nothing
  // while the username is still there, and is step 2 once it is gone. A password or code field
  // that has the focus counts although it is still opening.
  function step1Passed({el, value, opening}) {
    const fields = detector(), asked = fields.allInputs.filter(other => secretField(other) || (other === opening && asksSecret(other) && focusedInput() === other));
    if (asked.some(other => other.ownerDocument === el.ownerDocument)) return "asks";
    // A redraw can replace the field with a copy of itself; that is still step 1.
    if ((el.isConnected && visible(el, true)) || fields.usernames.some(other => other !== el && other.value === value)) return null;
    return asked.length ? "asks" : "gone";
  }
  // The windows of this page's own origin: this one, and its frames, hidden ones too.
  function sameOriginWindows(roots) {
    const windows = new Set([globalThis]);
    const add = child => { try { if (child?.document) windows.add(child); } catch { /* Another origin. */ } };
    for (const root of roots) for (const frame of root.querySelectorAll("iframe,frame")) add(frame.contentWindow);
    for (const win of windows) for (let index = 0; index < (win.length ?? 0); index++) add(win[index]);
    return windows;
  }
  // What an attribute of the form was since the attempt began, oldest first. The browser reports
  // each change, so a script that restores a value cannot undo that it was there.
  function since({form, changes, formObserver}, attribute) {
    changes.push(...(formObserver?.takeRecords() ?? []));
    return [...changes.filter(change => change.attributeName === attribute).map(change => change.oldValue), globalThis.__vaultFormPolicy.formAttribute(form, attribute)];
  }
  const alwaysPost = current => since(current, "method").every(method => String(method).trim().toLowerCase() === "post");
  // Where the form goes when it is sent. Null for a window Vault cannot reach.
  function targetWindow({win, roots, submit}, form, declared = globalThis.__vaultFormPolicy.formAttribute(form, "target")) {
    const own = submit?.submitter?.getAttribute?.("formtarget") ?? declared ??
      form.ownerDocument?.querySelector?.("base[target]")?.getAttribute("target") ?? "";
    const target = String(own), keyword = target.toLowerCase();
    if (["", "_self"].includes(keyword)) return win;
    if (keyword === "_top") return globalThis;
    if (keyword === "_parent") return win.parent ?? win;
    const named = win => { try { return win.name === target; } catch { return false; } };
    return keyword === "_blank" ? null : [...sameOriginWindows(roots)].find(named) ?? null;
  }
  function nameInQuery({username}, to) {
    const name = text => text.trim().toLowerCase();
    return [...to.searchParams.values()].some(text => name(text) === name(username));
  }
  // Whether this navigation sends the username, or its form, by GET. The address decides, as
  // the browser made it: a script can restore a form's method, or remove the form, in between,
  // and the event's form data follows the restored method.
  function sentByGet(current, {destination, formData, sourceElement}) {
    if (destination.sameDocument) return false; // A route: nothing is sent.
    const {destination: goesTo, formProperty} = globalThis.__vaultFormPolicy, {form, submit} = current;
    const plain = url => url.href.replace(/#.*$/, ""), to = new URL(destination.url);
    const sender = sourceElement?.form ?? sourceElement, forms = [];
    for (const [sent, button] of [[form, submit?.submitter], [sender, sourceElement?.form ? sourceElement : null]]) {
      const action = sent && typeof formProperty(sent, "action") === "string" ? goesTo(sent, button).action : null;
      if (typeof action === "string") forms.push({sent, action: new URL(action, location.href)});
    }
    // By POST a form goes to its action as it is, whatever query that has. After a GET with the
    // same text the action can have that query already, so the form has to have been a POST.
    if (formData && (!form || alwaysPost(current)) && forms.some(({action}) => plain(action) === plain(to))) return false;
    if (nameInQuery(current, to)) return true;
    // By GET it goes to its action with a query of its own controls instead of the action's own.
    for (const {sent, action} of forms) {
      const names = new Set([...(formProperty(sent, "elements") ?? [])].map(control => control.name).filter(Boolean));
      if (to.pathname === action.pathname && (formData || plain(to) !== plain(action)) && to.href.includes("?") &&
          [...to.searchParams.keys()].every(name => names.has(name))) return true;
    }
    // Only links, forms and their buttons are named as the source.
    return !formData && Boolean(sender) && !["A", "AREA"].includes(sender.tagName?.toUpperCase?.());
  }
  // The navigations that the page started since the last look. True if the browser sends a form
  // by POST; false if one of them sends the name by GET or leaves the origin, whatever else
  // starts beside it; null if they do not decide anything. A new route does not, and neither
  // does a next page that only starts to load: a script can still send the form after that.
  function step1Moved(current) {
    const moves = current.moves.splice(0).filter(({event}) => !event.defaultPrevented);
    // Every window here has this origin. A blank frame's own location does not show it.
    if (moves.some(({event, byGet}) => byGet || new URL(event.destination.url).origin !== location.origin)) return false;
    return moves.some(({event}) => !event.destination.sameDocument && event.formData) || null;
  }
  // Whether the page itself has opened another page, which is still on its way.
  const nextPage = ({next}) => Boolean(next) && !next.event.defaultPrevented && !next.event.signal?.aborted;
  // While the key, press, submit or navigation is still with the page's handlers, they can
  // cancel it or change the form, and only then does the browser act on it.
  function step1Running() {
    return Boolean(step1) && [step1.key, step1.click?.event, step1.submit?.event, ...step1.moves.map(move => move.event)].some(event => event?.eventPhase);
  }
  // Whether a press of this button makes the browser send its form. A handler can disable the
  // button, and a form with an invalid control is not sent. Read without checkValidity(), which
  // would tell the page again.
  function pressSends(control) {
    if (!control || control.isConnected === false || control.disabled || control.matches?.(":disabled") ||
        !["submit", "image"].includes(control.type) || !control.form) return false;
    const {formProperty} = globalThis.__vaultFormPolicy;
    return Boolean(formProperty(control.form, "noValidate") || control.formNoValidate) ||
      [...(formProperty(control.form, "elements") ?? [])].every(el => !el.willValidate || el.validity?.valid !== false);
  }
  // How the browser itself sends the form for this submission: "get"; "post", which a navigation
  // will confirm; "posted", if the receiving window reports none; or null if it sends nothing.
  // A page can keep the submit event from Vault. Then the press tells that a navigation will
  // decide, but it is never proof by itself.
  function nativeSubmission(current) {
    const {click, submit, watched} = current, form = submit ? submit.form : click?.control.form;
    if (!form || form.isConnected === false || (submit ?? click).event.defaultPrevented) return null;
    if (!submit && !pressSends(click.control)) return null;
    // The form as the page's handlers left it: a method they changed counts.
    const {method, canFill} = globalThis.__vaultFormPolicy.destination(form, submit ? submit.submitter : click.control);
    if (method === "dialog") return null;
    if (method !== "post" || !canFill) return "get";
    if (!submit || watched.has(targetWindow(current, form))) return "post";
    // Nothing will confirm it, so the event has to have shown a POST as it left the page.
    return submit.left === "get" ? "get" : submit.left === "post" ? "posted" : "post";
  }
  // Whether a script can have sent the form by GET to a window without navigation events, such
  // as a blank frame. Only a form that was a POST all the time is known to be sent by POST. The
  // address of a frame that has loaded can prove a GET, but no POST: a redirect takes the query
  // of a GET away.
  function hiddenGet(current) {
    const {form, win, submit, watched} = current;
    if (!form) return false;
    // form.submit() does not use the button's own target.
    const targets = [targetWindow(current, form), ...since(current, "target").map(target => targetWindow({...current, submit: null}, form, target))].filter(target => target !== win && !watched.has(target));
    const showsGet = target => {
      let href = "";
      try { href = target.location.href; } catch { /* Not reachable. */ }
      return /^https:/.test(href) && sentByGet(current, {destination: {url: href}});
    };
    return targets.length > 0 && (targets.some(showsGet) || !globalThis.__vaultFormPolicy.safeSubmission(form, submit?.submitter) || !alwaysPost(current));
  }
  // A handler can show step 2, and focus it or announce a new route, before it is known what
  // becomes of step 1. Opening and filling step 2 wait until it is.
  async function step1Decided() {
    const later = delay => new Promise(resolve => setTimeout(resolve, delay));
    // Never in the middle of a page's script: WebKit reports a new route while that still runs,
    // and it can show step 2 right after.
    do await later(0); while (step1Running());
    settleStep1();
    while (step1?.pausing && !step1.paused) await later(5);
  }
  // Runs before anything that can open or fill step 2, so the worker hears of step 1 first.
  // That the page goes away proves nothing: the user can reload it or go back.
  function settleStep1() {
    if (!step1 || step1Running()) return;
    const {el, value, click, leaving, edited} = step1, native = nativeSubmission(step1);
    if (click?.event.defaultPrevented || (!edited && el.value && el.value !== value)) return discardStep1();
    if (native === "get" || (native && el.value !== value)) return discardStep1();
    if (native === "posted") return sendStep1();
    const moved = step1Moved(step1);
    if (moved !== null) return moved && !hiddenGet(step1) ? sendStep1() : discardStep1();
    // While the browser sends the form, its navigation decides, not what the page shows meanwhile.
    // A username that is only gone proves nothing yet: a script can hide it while it is busy, and
    // send the form by GET after that. It counts when the page asks for more.
    if (native || leaving || edited || step1Passed(step1) !== "asks") return;
    if (hiddenGet(step1)) return discardStep1();
    if (step1.paused) return sendStep1();
    // A script can send the form and show step 2 in one go. The browser reports that navigation
    // a task later, so give it the time before the page's word counts.
    const current = step1;
    current.pausing ??= setTimeout(() => { current.paused = true; if (step1 === current) settleStep1(); }, step1Pause);
  }
  // The page is about to go. If the page started that itself, each window tells it once, and
  // the attempt stays open until the page is gone. Any other time it is the user, who reloads or
  // leaves. Decide then: what the page's own handlers do to the form from here on, such as
  // hiding it behind a spinner, says nothing about step 1.
  function onBeforeUnload(source) {
    if (!step1) return;
    const {next, win} = step1;
    if (next && [win, next.source].includes(source) && !next.unloads.has(source)) { next.unloads.add(source); return settleStep1(); }
    step1.leaving = true;
    settleStep1(); discardStep1();
  }
  // The page is gone. If it opened the next one itself, and sent nothing by GET until now, that
  // was step 1.
  function leaveStep1() {
    if (!step1) return;
    step1.leaving = true;
    settleStep1();
    if (step1 && nextPage(step1) && !hiddenGet(step1)) sendStep1(); else discardStep1();
  }
  // The browser's own Reload and address bar send no such event, so a reload here is the page's.
  // A step through the history can be the user's Back.
  function onNavigate(event, source) {
    if (!step1 || event.downloadRequest != null) return;
    const {el, form, win} = step1, {destination, formData, sourceElement} = event, byGet = sentByGet(step1, event);
    // The username's own window, or one around it that goes to another page.
    let holds = source === win;
    for (let inner = win; !holds && !destination.sameDocument && inner.parent && inner.parent !== inner; inner = inner.parent) holds = inner.parent === source;
    if (!holds) {
      // Any other frame lives its own life. It counts only when it receives the username's form,
      // or a GET that carries the name.
      const receives = Boolean(form) && ((sourceElement?.form ?? sourceElement) === form || source === targetWindow(step1, form));
      if (!(byGet ? receives || nameInQuery(step1, new URL(destination.url)) : receives && formData)) return;
    } else if (event.navigationType === "traverse") return discardStep1();
    else if (!destination.sameDocument) {
      if (step1.edited) return discardStep1(); // The page before that never came.
      step1.next = {event, source, latest: true, unloads: new Set()};
    } else if (step1.next) step1.next.latest = false;
    step1.moves.push({event, byGet});
    setTimeout(settleStep1, 0);
  }
  function onSubmit(event) {
    if (!event.isTrusted) return;
    const form = event.target;
    // A click handler can disable the field before it submits. Its text still counts.
    const armed = step1 && step1.el.form === form && step1.el.value === step1.value ? step1 : null;
    const typed = armed ?? typedStep1();
    // Another form of the page, such as a choice of how to sign in, is the user going on.
    if (typed?.el.form !== form) return endStep1();
    if (!globalThis.__vaultFormPolicy.allowedAction(typed.el) ||
        (event.submitter && globalThis.__vaultAutoSubmit.decoy(event.submitter))) return discardStep1();
    // After dispatch, an event from inside a shadow root no longer has its target.
    const submit = {event, form, submitter: event.submitter, left: null};
    armStep1(typed, {submit});
    // The method as the event leaves the page: a script that sends the form itself can restore
    // it before the task below. These listeners come after the page's own at each step, and the
    // last one that runs has the final word. It matters only where no navigation tells.
    const look = () => { submit.left = globalThis.__vaultFormPolicy.destination(form, submit.submitter).method; };
    for (const target of new Set([form, form.getRootNode?.() ?? document, step1.win])) target.addEventListener("submit", look, {signal: step1.listening.signal});
    // Decided after the page's handlers. A cancelled submit waits for the page to move on.
    setTimeout(settleStep1, 0);
  }
  function onClick(event) {
    if (!event.isTrusted || !typedUsername) return;
    const path = event.composedPath();
    const control = path.find(node => node.matches?.("a,button,input,select,textarea,label,summary,[role=button],[role=link]"));
    // Enter clicks the form's default button. If the page cancels that click, nothing was submitted.
    if (step1?.key && event.detail === 0 && control?.form && control.form === step1.el.form && ["submit", "image"].includes(control.type)) {
      step1.click = {event, control}; return;
    }
    const typed = typedStep1();
    const button = typed && globalThis.__vaultAutoSubmit.submissionPlan([typed.el], typed.fields, location.href)?.submitter;
    if (button && path.includes(button) && !button.disabled && button.getAttribute("aria-disabled") !== "true") armStep1(typed, {click: {event, control: button}});
    else if (control) endStep1();
  }
  function onStep1Key(event) {
    if (!event.isTrusted) return;
    if (!passiveKeys.includes(event.key)) endStep1();
    if (event.key !== "Enter" || event.isComposing || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey) return;
    const typed = typedStep1();
    if (typed?.el === event.composedPath()[0]) armStep1(typed, {key: event}); else endStep1();
  }
  function onInput(event) {
    trackTyped(event);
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
    onStep1Key(event);
    if (event.isTrusted && event.key === "Tab") { lastTab = {event, time: Date.now()}; reportFrameTab(event); }
    if (event.key === "Escape") close();
    if (event.isTrusted && event.key === "ArrowDown" && frame && focusedInput() === anchor) {
      event.preventDefault(); frame.focus();
    }
  }
  function onPageHide() {
    leaveStep1(); forgetStep1(); close();
  }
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
      if (unlocking) clearTimeout(focusTimer);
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
  document.addEventListener("click", onClick, true);
  document.addEventListener("submit", onSubmit, true);
  addEventListener("scroll", position, true); addEventListener("resize", position);
  globalThis.visualViewport?.addEventListener("resize", position);
  globalThis.visualViewport?.addEventListener("scroll", position);
  addEventListener("pagehide", onPageHide);
  addEventListener("message", onPickerMessage);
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
    if (step1) await step1Decided();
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
        scope.addEventListener("click", onClick, true);
      }
      // Submit does not leave a shadow root.
      if (scope !== document) scope.addEventListener("submit", onSubmit, true);
    }
    const field = fields.codeTargets.find(el => !el.value) ?? fields.passwords.find(el => !el.value);
    if (field && !attemptedFields.has(field)) {
      const mode = fields.codeTargets.includes(field) ? "code" : "login";
      const result = await automaticFill(mode);
      if (result && "filled" in result) attemptedFields.add(field);
      if (!disposed && result?.filled === false && field.isConnected && !field.value) show(field);
    }
    const focused = focusedInput();
    if (!disposed && focused && !focused.value && kind(focused)) show(focused);
  }
  const observer = new MutationObserver(() => { if (host && !intact()) close(); clearTimeout(timer); timer = setTimeout(inspectCode, 180); });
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
    disposed = true; forgetStep1(); close(); clearTimeout(timer); clearInterval(routeTimer); observer.disconnect();
    removeEventListener("popstate", inspectCode); removeEventListener("hashchange", inspectCode);
    for (const scope of observedRoots) if (scope !== document && scope.nodeType === 9) {
      scope.removeEventListener("focusin", onFocus, true); scope.removeEventListener("focusout", onFocusOut, true);
      scope.removeEventListener("pointerdown", onPointer, true); scope.removeEventListener("keydown", onKey, true);
      scope.removeEventListener("input", onInput, true); scope.removeEventListener("click", onClick, true);
    }
    for (const scope of observedRoots) if (scope !== document) scope.removeEventListener("submit", onSubmit, true);
    observedRoots.clear();
    document.removeEventListener("focusin", onFocus, true);
    document.removeEventListener("focusout", onFocusOut, true);
    document.removeEventListener("pointerdown", onPointer, true);
    document.removeEventListener("keydown", onKey, true);
    document.removeEventListener("input", onInput, true);
    document.removeEventListener("click", onClick, true);
    document.removeEventListener("submit", onSubmit, true);
    removeEventListener("scroll", position, true); removeEventListener("resize", position);
    globalThis.visualViewport?.removeEventListener("resize", position);
    globalThis.visualViewport?.removeEventListener("scroll", position);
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
  globalThis.__vaultInline = {version, dispose, inspectFocused, frameAnchor, loginAnchor, editedSince, forgetStep1, isLive: () => {
    try { return !disposed && Boolean(chrome.runtime.id); } catch { return false; }
  }};
  inspectFocused();
})();
