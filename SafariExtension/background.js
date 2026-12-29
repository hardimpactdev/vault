// Safari transport. Shared field/picker code lives in ChromeExtension; no page
// script receives account labels, keys or OTP seeds. Nothing here is persisted.
const api = globalThis.browser ?? globalThis.chrome;
const sessions = new Map();
// Opaque native proposal handles only. Passwords are never retained here.
const saves = new Map();
const captureSources = new Map();
const attempts = new Set();
const pending = new Set();
const refreshedDocuments = new Map();
// Tabs whose submitted step-1 username Vault's memory holds (security-review/70), so that
// Vault can be told to forget it. Safari unloads this script when idle, so the entries are in
// its memory-only session storage: origin, document and time, never the username.
const step1Key = tabId => `vault-step1:${tabId}`;
const step1Lifetime = 300000;
// Set before a page gets a login, so that no failure afterwards, nor an unloaded script, lets
// the same first step send a password again. Only a new first step removes it.
const usedKey = tabId => `vault-step1-used:${tabId}`;
const step1Used = async tabId => (await api.storage.session.get(usedKey(tabId)))[usedKey(tabId)] === true;
const useStep1 = tabId => api.storage.session.set({[usedKey(tabId)]: true});
async function renewStep1(tabId) {
  for (const key of attempts) if (key.startsWith(`${tabId}:`) && key.endsWith(":login")) attempts.delete(key);
  await api.storage.session.remove(usedKey(tabId));
}
// Changes run in order and every reader waits for them, so a list that is opened right
// after a submission already follows it.
let step1Changes = Promise.resolve();
const extensionURL = api.runtime.getURL("");
const extensionOrigin = new URL(extensionURL).host;

async function native(source, action, extra = {}) {
  const id = crypto.randomUUID();
  const response = await api.runtime.sendNativeMessage("com.nckrtl.vault", {
    version: 1, id, action, url: source.url, tab: source.tabId, document: source.document,
    mode: source.mode ?? "login", allowUnlock: false, profile: "default", ...extra
  });
  if (response?.id !== id) throw new Error(response?.message || "Vault could not connect. Open Vault and try again.");
  return response;
}
async function probe(tabId) {
  const tab = await api.tabs.get(tabId);
  const url = new URL(tab.url);
  if (!tab.active || url.protocol !== "https:" || url.username || url.password) throw new Error("Focus the login page again.");
  const [result] = await api.scripting.executeScript({target: {tabId, frameIds: [0]}, func: () => ({
    document: globalThis.__vaultSafariDocument, url: location.href,
    visible: window === window.top && document.visibilityState === "visible"
  })});
  if (!result?.result?.visible || !result.result.document || result.result.url !== tab.url) throw new Error("The page changed.");
  return {tabId, document: result.result.document, url: tab.url};
}
async function live(source) {
  const current = await probe(source.tabId);
  if (current.document !== source.document || current.url !== source.url) throw new Error("The page changed. Focus the field again.");
}
async function trusted(message, sender) {
  if (!Number.isInteger(sender.tab?.id) || sender.tab.id < 0 || sender.frameId !== 0 || !sender.url || !message.documentID) return null;
  const source = await probe(sender.tab.id);
  if (source.document !== message.documentID || new URL(sender.url).origin !== new URL(source.url).origin) return null;
  return source;
}
function originOf(url) { try { return new URL(url).origin; } catch { return null; } }
function rememberStep1(message, sender) {
  // A submission can replace its document before this runs, so the live document is not
  // required, as for a password capture. The tab must still be on the sender's exact origin.
  const {username, documentID, time} = message, tabId = sender.tab?.id, origin = originOf(sender.url);
  if (!Number.isInteger(tabId) || tabId < 0 || sender.frameId !== 0 || !origin?.startsWith("https://") || typeof documentID !== "string" ||
      typeof username !== "string" || !username.trim() || new TextEncoder().encode(username).length > 256 || !Number.isFinite(time) ||
      message.contentVersion !== api.runtime.getManifest().version) return;
  step1Changes = step1Changes.then(async () => {
    const {url} = await api.tabs.get(tabId);
    if (originOf(url) !== origin || Date.now() - time >= step1Lifetime) return;
    await api.storage.session.set({[step1Key(tabId)]: {origin, document: documentID, time}});
    // Vault counts the five minutes from the submission, however long this takes to arrive.
    const {status} = await native({tabId, document: documentID, url}, "remember-username", {username, time});
    // May fill one password again, also in the same document. Until Vault has the new
    // username, it still holds the earlier first step.
    if (status === "remembered") await renewStep1(tabId);
  }).catch(() => {});
}
function forgetStep1(tabId, origin = null) {
  step1Changes = step1Changes.then(async () => {
    const key = step1Key(tabId), entry = (await api.storage.session.get(key))[key];
    if (!entry || entry.origin === origin) return;
    await api.storage.session.remove(key);
    // After five minutes Vault has forgotten it by itself.
    if (Date.now() - entry.time < step1Lifetime) await native({tabId, document: entry.document, url: entry.origin}, "remember-username");
  }).catch(() => {});
}
async function fields(source, operation, credential = null, options = {}) {
  await live(source);
  return inject(source, operation, credential, options);
}
async function inject(source, operation, credential, options) {
  const [result] = await api.scripting.executeScript({target: {tabId: source.tabId, frameIds: [0]},
    func: (nonce, operation, url, credential, options) => {
      if (globalThis.__vaultSafariDocument !== nonce || document.visibilityState !== "visible") return {error: "The page changed."};
      if (["inspect-new-password", "inspect-save", "capture-password", "generate-fill"].includes(operation))
        return globalThis.__vaultPasswordFields?.(operation, url, credential, options);
      return globalThis.__vaultPageFields?.(operation, url, credential, options);
    }, args: [source.document, operation, source.url, credential, options]});
  return result?.result;
}
async function content(source, message) {
  await live(source);
  return api.tabs.sendMessage(source.tabId, {...message, documentID: source.document}, {frameId: 0});
}
async function verify(session) {
  if (sessions.get(session.token) !== session) throw new Error("Focus the field again.");
  const result = await content(session, {action: "verify-inline", token: session.token});
  if (result?.visible !== true) throw new Error("Focus the field again.");
}
function cancelOffer(session, offer) {
  if (offer) native(session, "cancel", {token: offer}).catch(() => {});
}
function dropOffer(session) {
  const {offer} = session;
  session.offer = session.offered = null;
  cancelOffer(session, offer);
}
// A username picker whose field became the password field hands its offer to the password
// picker. list() cancels it after the next one is taken, so an unlock that nothing has used
// yet, and the step-1 username with it, survives the change.
function takeOffer({action, mode, replaces, documentID}, sender) {
  const session = action === "open-inline" && mode === "login" ? sessions.get(replaces) : null;
  if (!session?.offer || session.mode !== "login" || sender.tab?.id !== session.tabId || sender.frameId !== 0 || documentID !== session.document) return null;
  const {offer} = session;
  session.offer = session.offered = null;
  return {session, offer};
}
// The login list follows the text in its username field. `revision` counts the user's
// edits; `queryRevision` is the edit `query` belongs to, which lags while the user types.
const maxQueryBytes = 256;
function boundedQuery(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) return "";
  // Native hosts refuse longer queries. Cut between characters, never inside one.
  const bytes = new Uint8Array(maxQueryBytes);
  const {written} = new TextEncoder().encodeInto(text, bytes);
  return new TextDecoder().decode(bytes.subarray(0, written));
}
function followsUsername(session) { return session.mode === "login" && session.field === "username"; }
// The right of a pick in a username picker to replace the text it was made for. `edit` is
// the content script's own number for that text.
function replacementFor(session, edit) {
  return followsUsername(session) ? {replaceUsernameToken: session.token, pickedEdit: edit} : null;
}
function typed(message, sender) {
  // Synchronous: a click handled after this message must find the old rows gone. The
  // session was opened by this exact document, and native requests recheck it.
  const session = sessions.get(message.token);
  if (!session || !followsUsername(session) || sender.tab?.id !== session.tabId ||
      sender.frameId !== 0 || message.documentID !== session.document || !sender.url ||
      new URL(sender.url).origin !== new URL(session.url).origin) return;
  session.revision++; session.offered = null; session.edit = message.edit ?? 0;
  // Withdraw a pick, also one that Vault already has; select() discards its reply. A new
  // pick need not wait for that. `true` is a password action, not a pick.
  if (session.selecting !== true) session.selecting = false;
  session.port?.postMessage({status: "filtering"});
  if (message.action !== "filter-inline") return;
  session.query = boundedQuery(message.query); session.queryRevision = session.revision;
  // A list on its way is followed by one for the newest text. A locked picker keeps its
  // Unlock button; the unlock lists the newest text.
  if (session.port && !session.loading && !session.lockedReported) load(session, false, true).catch(error => fail(session, error));
}
function close(token, discard = false, generated = false) {
  const session = sessions.get(token);
  if (!session) return;
  if (discard && session.saveToken) {
    native({...session, mode: "save"}, "discard-save", {token: session.saveToken}).catch(() => {});
    forgetSave(session.tabId);
  }
  sessions.delete(token); clearTimeout(session.timeout); clearInterval(session.poll);
  dropOffer(session);
  content(session, {action: "dismiss-inline", token, generated}).catch(() => {}).finally(() => session.port?.disconnect());
}
function fail(session, error) {
  if (sessions.get(session.token) === session) session.port?.postMessage({status: "error", message: error?.message || "Vault could not fill this page."});
}
async function apply(source, response, automaticPassword = false, replacement = null) {
  if (response.status !== "ok" || !response.credential || !response.token) throw new Error(response.message || "Choose the account again.");
  const submissionToken = crypto.randomUUID();
  // The page has, or may have, an automatic password: Vault must not send it again.
  const useUp = () => native(source, "commit", {token: response.token, stage: "password"});
  try {
    await live(source);
    const login = source.mode === "login", used = login && await step1Used(source.tabId);
    if (login) await useStep1(source.tabId);
    let result;
    try {
      result = await inject(source, source.mode, response.credential, {submissionToken, automaticPassword, ...replacement});
    } catch (error) {
      if (automaticPassword) await useUp();
      throw error;
    }
    response.credential = undefined;
    // Without an answer the page may have the password.
    const refused = Boolean(result) && !result.filled && !result.delivered;
    if (login && !used && refused) await api.storage.session.remove(usedKey(source.tabId));
    if (result?.superseded) return false;
    if (!result?.filled) {
      if (automaticPassword && !refused) await useUp();
      throw Object.assign(new Error(result?.error || "The form changed."), {refused});
    }
    const stage = source.mode === "code" ? source.mode : result.loginStage;
    const committed = await native(source, "commit", {token: response.token, stage});
    if (committed.status !== "committed") throw new Error("Filled. Continue manually; the account handoff expired.");
    if (stage === "username") await renewStep1(source.tabId); // This pick is a new first step.
    for (const key of attempts) if (key.startsWith(`${source.tabId}:`)) attempts.delete(key);
    // Payment forms are never submitted for the user.
    if (result.canSubmit) await fields(source, "submit-login", {submissionToken});
    // A page navigation may have replaced this document. Only nudge the current
    // top document; it sends its own authenticated document nonce back to us.
    api.tabs.sendMessage(source.tabId, {action: "inspect-code"}, {frameId: 0}).catch(() => {});
    return true;
  } finally { response.credential = undefined; }
}
async function automatic(source) {
  const key = `${source.tabId}:${source.document}:${source.url}:${source.mode}`;
  if (pending.has(source.tabId)) return false;
  pending.add(source.tabId);
  try {
    await step1Changes;
    if (attempts.has(key) || (source.mode === "login" && await step1Used(source.tabId))) return false;
    const inspection = await fields(source, source.mode === "login" ? "inspect-password" : "inspect-code");
    if (!inspection || inspection.error) return false;
    const result = await native(source, "continue");
    if (result.status !== "ok") return false;
    try { await apply(source, result, source.mode === "login"); }
    catch (error) {
      if (source.mode !== "login" || !error.refused) throw error;
      // The page got nothing. Its picker opens instead, without a message.
      cancelOffer(source, result.token);
      return false;
    }
    attempts.add(key);
    return true;
  } finally { pending.delete(source.tabId); }
}
function forgetSave(tabId) {
  const value = saves.get(tabId); clearTimeout(value?.timeout); saves.delete(tabId);
}
async function stageSave(source, captured) {
  if (typeof captured?.username !== "string" || typeof captured?.password !== "string") throw new Error("Enter a password first.");
  let result;
  try {
    result = await native({...source, mode: "save"}, "stage-save", {username: captured.username, password: captured.password});
  } finally { captured.password = undefined; }
  if (result.status !== "staged" || !result.token) throw new Error(result.message || "Could not prepare this save.");
  forgetSave(source.tabId);
  const value = {token: result.token, origin: new URL(source.url).origin};
  value.timeout = setTimeout(() => {
    if (saves.get(source.tabId) !== value) return;
    forgetSave(source.tabId);
    native({...source, mode: "save"}, "discard-save", {token: value.token}).catch(() => {});
  }, 120000);
  saves.set(source.tabId, value);
  return result.token;
}
async function showSave(source) {
  const saved = saves.get(source.tabId);
  if (!saved || saved.origin !== new URL(source.url).origin) return {};
  if ([...sessions.values()].some(s => s.tabId === source.tabId && s.document === source.document && s.url === source.url && s.mode === "save")) return {};
  for (const [key, session] of sessions) if (session.tabId === source.tabId) close(key);
  const token = crypto.randomUUID();
  sessions.set(token, {...source, mode: "save", token, saveToken: saved.token, timeout: setTimeout(() => close(token), 120000)});
  try { await content(source, {action: "show-save", token}); }
  catch { close(token); }
  return {};
}
async function reviewSave(session, allowUnlock = false) {
  const result = await native(session, "review-save", {token: session.saveToken, allowUnlock});
  await verify(session);
  session.lockedReported = result.status === "locked";
  if (["unchanged", "saved"].includes(result.status)) { forgetSave(session.tabId); close(session.token); return; }
  if (result.status === "save-review") {
    session.offered = new Set(result.suggestions.map(item => item.id));
    session.canCreate = result.canCreate === true;
  }
  // Only this protected extension iframe sees account labels and website.
  session.port.postMessage(result);
}
async function passwordAction(session, action, message) {
  await verify(session);
  if (action === "generate") {
    if (session.mode !== "new-password") throw new Error("Choose a new password field.");
    const offer = await native(session, "list", {allowUnlock: true});
    await verify(session);
    if (offer.status !== "suggestions") throw new Error(offer.message || "Unlock was cancelled. Try again.");
    if (session.offer) await native(session, "cancel", {token: session.offer});
    session.offer = offer.token;
    const generated = await native(session, "generate", {token: session.offer});
    await verify(session);
    if (generated.status !== "generated") throw new Error(generated.message || "Unlock Vault again.");
    let filled;
    try { filled = await fields(session, "generate-fill", generated.credential); }
    finally { generated.credential = undefined; }
    if (!filled?.filled) throw new Error(filled?.error || "The form changed.");
    // Keep the populated field editable. No website submission or vault write.
    captureSources.set(session.tabId, {tabId: session.tabId, document: session.document, url: session.url, until: Date.now() + 120000});
    close(session.token, false, true);
    return;
  }
  if (action === "prepare-save") {
    const captured = await fields(session, "capture-password");
    if (captured?.error) throw new Error(captured.error);
    await stageSave(session, captured);
    close(session.token);
    await showSave(session);
    return;
  }
  if (action === "save") {
    if (session.mode !== "save" || (!message.itemID && !session.canCreate) ||
        (message.itemID && !session.offered?.has(message.itemID))) throw new Error("Review this account again.");
    const result = await native(session, "save", {token: session.saveToken, itemID: message.itemID ?? null,
      username: typeof message.username === "string" ? message.username : null});
    await verify(session);
    if (result.status === "saved") {
      forgetSave(session.tabId); session.port.postMessage({status: "saved", message: result.message});
      setTimeout(() => close(session.token), 1400);
    } else if (result.status === "save-review") {
      session.offered = new Set(result.suggestions.map(item => item.id)); session.canCreate = result.canCreate;
      session.port.postMessage(result);
    } else session.port.postMessage(result);
  }
}
async function load(session, allowUnlock, filterUpdate = false) {
  if (session.loading) return;
  session.loading = true;
  try {
    await verify(session);
    if (session.mode === "save") { await reviewSave(session, allowUnlock); return; }
    for (;;) {
      const {queryRevision} = session;
      await list(session, allowUnlock, filterUpdate);
      if (sessions.get(session.token) !== session || session.queryRevision === queryRevision) return;
      // The user typed on during that request. Only the newest text is asked for.
      allowUnlock = false; filterUpdate = true;
    }
  } catch (error) { if (session.mode !== "save") dropOffer(session); throw error; }
  finally { session.loading = false; }
}
async function list(session, allowUnlock, filterUpdate) {
  const revision = session.queryRevision;
  await step1Changes;
  const result = await native(session, "list", {allowUnlock, ...(session.query ? {query: session.query} : {}),
    ...(session.field ? {field: session.field} : {}), ...(session.showAll ? {showAll: true} : {})});
  // Closed meanwhile: close() cancelled the earlier offer, this one is an orphan.
  if (sessions.get(session.token) !== session) { cancelOffer(session, result.token); return; }
  // Take the new offer before cancelling the earlier one. Cancelling the last offer ends an
  // unlock that nothing has used yet, so one offer is always held, even for superseded text.
  const previous = session.offer;
  session.offer = result.token ?? null; session.offered = null;
  cancelOffer(session, previous);
  await verify(session);
  if (result.status === "locked") {
    session.lockedReported = true;
    if (session.mode === "new-password") { session.port.postMessage({status: "suggestions", suggestions: [], passwordTools: true}); return; }
    session.port.postMessage(result.message ? {status: "error", message: result.message} : {status: "locked"});
    return;
  }
  session.lockedReported = false;
  if (result.status !== "suggestions") throw new Error(result.message || "Vault is unavailable.");
  // An explicit unlock on an OTP step continues the account already chosen
  // on this exact tab/origin. A generic suggested identity cannot select it.
  if (session.mode === "code") {
    const continued = await native(session, "continue");
    if (continued.status === "ok") { await verify(session); await apply(session, continued); close(session.token); return; }
  }
  const inspection = await fields(session, "inspect-save");
  // Rows for text the user has typed past are never shown or offered.
  if (sessions.get(session.token) !== session || session.revision !== revision) return;
  session.offered = new Set(result.suggestions.map(item => item.id));
  session.narrowed = session.field === "password" && result.narrowed === true;
  session.port.postMessage({status: "suggestions", mode: session.mode, suggestions: result.suggestions,
    ...(Number.isInteger(result.totalCount) ? {totalCount: result.totalCount} : {}), ...(session.narrowed ? {narrowed: true} : {}), ...(filterUpdate ? {filterUpdate: true} : {}),
    passwordTools: session.mode === "new-password", canSave: inspection?.canSave === true});
  loadIcons(session, result.suggestions);
}
async function select(session, itemID) {
  const pick = session.selecting = {}, {offer, edit} = session;
  // Typing, or closing the picker, withdraws the pick at any point before the fill.
  const current = () => sessions.get(session.token) === session && session.selecting === pick;
  let receipt = null;
  try {
    await verify(session);
    if (!current()) return;
    const result = await native(session, "select", {token: offer, itemID});
    receipt = result.token ?? null;
    if (!current()) { result.credential = undefined; return; }
    await verify(session);
    if (!current()) { result.credential = undefined; return; }
    if (!await apply(session, result, false, replacementFor(session, edit))) return;
    receipt = null; // Committed.
    close(session.token);
  } catch (error) { if (current()) fail(session, error); }
  finally {
    if (receipt) {
      // Vault used up `offer` and issued this receipt for it. As with a superseded list,
      // hold it until the next list, so that an unused unlock does not end in between.
      if (sessions.get(session.token) === session && session.offer === offer) session.offer = receipt;
      else cancelOffer(session, receipt);
    }
    if (session.selecting === pick) session.selecting = false;
  }
}
async function loadIcons(session, items) {
  const {offer, offered} = session;
  const current = () => sessions.get(session.token) === session && session.offer === offer && session.offered === offered;
  for (const item of items) {
    if (!offer || !current()) return;
    try {
      const response = await native(session, "icon", {token: offer, itemID: item.id});
      if (!current()) return;
      if (response.status === "icon") session.port.postMessage({status: "icon", itemID: item.id, data: response.iconData});
    } catch { return; }
  }
}
api.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.url === api.runtime.getURL("setup.html") && message?.action === "check") {
    const source = {url: "https://vault.invalid", tabId: 0, document: crypto.randomUUID()};
    native(source, "ping").then(reply).catch(() => reply({status: "error"})); return true;
  }
  if (message?.action === "remember-step1-username") { rememberStep1(message, sender); reply({}); return; }
  if (["invalidate-inline", "filter-inline"].includes(message?.action)) { typed(message, sender); reply({}); return; }
  if (!["open-inline", "close-inline", "automatic-login", "automatic-code", "capture-password", "resume-save", "password-tools"].includes(message?.action)) return;
  let taken = takeOffer(message, sender);
  (async () => {
    // Submit can replace the document before an executeScript probe completes.
    // Ingress-only exception: accept a capture from a recently verified top
    // document on this still-active exact origin. This authorizes only staging
    // the supplied form values, never reading vault data or writing a login.
    // Review, unlock, generation and save still require a live protected picker.
    if (message.action === "capture-password" && message.contentVersion === api.runtime.getManifest().version) {
      const captured = captureSources.get(sender.tab?.id);
      // A single-page app can change its route between focus and submit. Compare the
      // origin, as Chrome does; the document nonce still binds the capture.
      if (!captured || sender.frameId !== 0 || new URL(sender.url).origin !== new URL(captured.url).origin ||
          message.documentID !== captured.document || Date.now() > captured.until) return {};
      const tab = await api.tabs.get(captured.tabId), url = new URL(tab.url);
      if (!tab.active || url.protocol !== "https:" || url.username || url.password || url.origin !== new URL(captured.url).origin) return {};
      captureSources.delete(captured.tabId);
      await stageSave(captured, message);
      try { await showSave(await probe(captured.tabId)); } catch { /* New document resumes the opaque proposal. */ }
      return {};
    }
    const source = await trusted(message, sender);
    if (!source) return {};
    if (message.action === "close-inline") {
      const session = sessions.get(message.token);
      if (session?.tabId === source.tabId && session.document === source.document) close(message.token);
      return {};
    }
    if (message.contentVersion !== api.runtime.getManifest().version) {
      // An already-open Safari page can keep its old isolated-world scripts
      // while the picker/background load from the updated app. Replace them
      // together before using that page, preserving its document nonce.
      let refresh = refreshedDocuments.get(source.tabId);
      if (refresh?.document !== source.document) {
        refresh = {document: source.document, promise: api.scripting.executeScript({
          target: {tabId: source.tabId, frameIds: [0]}, files: ["content.js", "inline.js"]
        })};
        refreshedDocuments.set(source.tabId, refresh);
      }
      try { await refresh.promise; }
      catch { refreshedDocuments.delete(source.tabId); }
      return {};
    }
    if (message.action === "password-tools") {
      const session = [...sessions.values()].find(s => s.tabId === source.tabId && s.document === source.document && s.mode !== "save");
      if (session?.port && !session.selecting && !session.loading) {
        await verify(session);
        captureSources.set(source.tabId, {...source, until: Date.now() + 120000});
        const result = await fields(session, "inspect-save");
        session.port.postMessage({status: "tools", passwordTools: session.mode === "new-password", canSave: result?.canSave === true});
      }
      return {};
    }
    if (message.action === "resume-save") return showSave(source);
    source.mode = message.action === "automatic-code" ? "code" : message.action === "automatic-login" ? "login" : message.mode;
    if (!["login", "code", "new-password"].includes(source.mode)) return {};
    if (message.action.startsWith("automatic-")) return {filled: await automatic(source)};
    const inspection = await fields(source, `inspect-${source.mode}`);
    if (!inspection || inspection.error) return {};
    if (source.mode !== "code") captureSources.set(source.tabId, {...source, until: Date.now() + 120000});
    for (const [token, session] of sessions) if (session.tabId === source.tabId) close(token);
    const token = crypto.randomUUID();
    const field = source.mode !== "login" ? null : message.field === "username" ? "username" : "password";
    sessions.set(token, {...source, token, field, query: field === "username" ? boundedQuery(message.query) : "", edit: message.edit ?? 0,
      revision: 0, queryRevision: 0, offer: taken?.offer ?? null, timeout: setTimeout(() => close(token), 120000)});
    taken = null;
    return {token};
  })().then(reply).catch(() => reply({})).finally(() => { if (taken) cancelOffer(taken.session, taken.offer); });
  return true;
});
api.runtime.onConnect.addListener(port => {
  if (!port.name.startsWith("vault-inline:")) return;
  const token = port.name.slice("vault-inline:".length), session = sessions.get(token), sender = port.sender;
  let url;
  try { url = new URL(sender?.url); } catch { port.disconnect(); return; }
  if (!session || session.port || sender?.tab?.id !== session.tabId || !(sender.frameId > 0) ||
      url.host !== extensionOrigin || sender.url !== api.runtime.getURL(`picker.html#${token}`)) { port.disconnect(); return; }
  session.port = port;
  port.onDisconnect.addListener(() => close(token));
  port.onMessage.addListener(message => {
    if (sessions.get(token) !== session) return;
    if (message.action === "close") return close(token, true);
    if (message.action === "resize" && Number.isFinite(message.height)) {
      content(session, {action: "resize-inline", token, height: Math.max(40, message.height)}).catch(() => close(token)); return;
    }
    if (["load", "unlock"].includes(message.action)) {
      load(session, message.action === "unlock").catch(error => fail(session, error)); return;
    }
    if (message.action === "show-all" && session.narrowed && session.offered && !session.selecting && !session.loading) {
      // A new list for this picker. list() holds its offer before it cancels this one, so an
      // unlock that nothing has used yet survives.
      session.showAll = true; session.narrowed = false; session.offered = null;
      load(session, false).catch(error => fail(session, error)); return;
    }
    if (["generate", "prepare-save", "save"].includes(message.action) && !session.selecting && !session.loading) {
      session.selecting = true;
      passwordAction(session, message.action, message).catch(error => fail(session, error)).finally(() => { session.selecting = false; });
      return;
    }
    if (message.action === "select" && session.offered?.has(message.itemID) && !session.selecting) {
      select(session, message.itemID);
    }
  });
  session.poll = setInterval(async () => {
    if (session.loading || session.selecting) return;
    try { await verify(session); }
    catch { close(token); return; }
    try {
      const status = await native(session, "status");
      if (sessions.get(token) !== session) return;
      if (status.status === "locked") {
        session.offered = null;
        if (!session.lockedReported) port.postMessage(session.mode === "new-password" ? {status: "suggestions", suggestions: [], passwordTools: true} : {status: "locked"});
        session.lockedReported = true;
      }
      // While the user types, the list for the finished text follows by itself.
      else if (!session.offered && session.queryRevision === session.revision) await load(session, false);
    } catch {
      // A native-process/transport failure is not a lock or a page change.
      // Keep the verified picker usable, but discard stale selectable rows.
      session.offered = null;
      fail(session, new Error("Could not connect to Vault. Try unlocking again."));
    }
  }, 2500);
});
api.tabs.onRemoved.addListener(tabId => {
  forgetSave(tabId); captureSources.delete(tabId);
  refreshedDocuments.delete(tabId); forgetStep1(tabId);
  api.storage.session.remove(usedKey(tabId)).catch(() => {});
  for (const [token, session] of sessions) if (session.tabId === tabId) close(token);
  for (const key of attempts) if (key.startsWith(`${tabId}:`)) attempts.delete(key);
});
api.tabs.onUpdated?.addListener((tabId, change, tab) => {
  // Another origin in this tab ends the sign-in, also when the user comes back.
  if (change.status === "loading" || change.url) forgetStep1(tabId, originOf(change.url ?? tab?.url));
});
