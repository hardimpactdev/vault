import {pageFields} from "./fields.js";
import {recentAccounts} from "./recent-account.js";
import {step1Expired, step1Usernames, validStep1Username} from "./step1-username.js";
import {bounded, diagnostics} from "./diagnostics.js";

// Memory only. Session storage holds only expiring account references, attempt
// document IDs and the username typed on a login's first step (step1-username.js);
// never passwords, codes, names, keys or OTP seeds.
const recent = recentAccounts(chrome.storage?.session);
const nextPassword = recentAccounts(chrome.storage?.session, "vault-login-next");
const step1 = step1Usernames(chrome.storage?.session, chrome.alarms);
// Changes to step1 run in order. Every reader waits for them, so a list that is opened
// right after a submission already follows it.
let step1Changes = Promise.resolve();
function changeStep1(change) {
  return step1Changes = step1Changes.then(change).catch(() => log.record("inline", "Could not update the sign-in step."));
}
// The active first step of a login in this tab: the username the user submitted, or Vault's
// pick. Each replaces the other, and both end after five minutes or on another origin.
async function activeStep1(tabId, origin) {
  await step1Changes;
  const typed = await step1.get(tabId, origin);
  if (typed) return {username: typed.username};
  const picked = await nextPassword.get(tabId);
  return picked?.origin === origin ? {itemID: picked.itemID} : null;
}
// A password step used the first step up. `recent` stays for the code step.
async function endStep1(tabId) {
  await nextPassword.delete(tabId);
  await changeStep1(() => step1.delete(tabId));
}
// A new first step may fill one password again, also in the same document.
async function allowPasswordAttempt(tabId) {
  await chrome.storage?.session.remove(`vault-login-attempt:${tabId}`);
  for (const key of automaticAttempts) if (key.startsWith(`login:${tabId}:`)) automaticAttempts.delete(key);
}
const sameUsername = (a, b) => typeof a === "string" && typeof b === "string" && a.trim().toLowerCase() === b.trim().toLowerCase();
const log = diagnostics(chrome.storage?.session);
globalThis.addEventListener?.("error", event => log.record("worker", event.error ?? event.message));
globalThis.addEventListener?.("unhandledrejection", event => log.record("worker", event.reason));
// A page that never answers a script (a frozen or prerendered document) fails the request
// instead of holding the request lock. Submission waits about a second, well within this limit.
const pageTimeout = 15000;
const unresponsive = "The page did not respond. Reload it and try again.";
function pageScript(request) { return bounded(chrome.scripting.executeScript(request), pageTimeout, unresponsive); }
function tabMessage(tabId, message, options) { return bounded(chrome.tabs.sendMessage(tabId, message, options), pageTimeout, unresponsive); }
// executeScript serializes pageFields without its module scope. Install its
// classic dependencies in the same isolated world and on the same target.
const fieldScripts = ["detector.js", "form-policy.js", "submit-guard.js", "card-plan.js",
  "fill-plan.js", "auto-submit.js", "fill-executor.js"];
async function fieldScript(request) {
  await pageScript({target: request.target, files: fieldScripts});
  return pageScript(request);
}
// One explicit fill at a time. The lock expires after the longest native request, so a
// request that never settles cannot block later fills until the extension is reloaded.
// Only the request that took the lock may release it: a late finally of an expired
// request leaves a newer request's lock alone.
let busyLock = null;
const lockLimit = 135000;
function busyNow() {
  if (busyLock && Date.now() - busyLock.since > lockLimit) {
    log.record("recovery", "Released a Vault request that did not finish.");
    busyLock = null;
  }
  return busyLock !== null;
}
// Chrome stops this worker when idle. The message that wakes it must not see the
// default "off" before the permission check answers, so every entry point waits for
// inlineReady(), which settles once the current website-access state is known.
let inlineEnabled = false;
let inlineState = null;
function readInlinePermission() {
  inlineState = Promise.resolve().then(() => chrome.permissions.contains({origins: ["https://*/*"]}))
    .then(enabled => (inlineEnabled = enabled), error => { log.record("setup", error); return inlineEnabled; });
  return inlineState;
}
const inlineReady = () => inlineState ?? readInlinePermission();
const host = "com.nckrtl.vault";

chrome.runtime.onInstalled.addListener(details => {
  // Chrome can retain per-tab toolbar errors across an unpacked reload. Clear
  // those presentation overrides so the next click executes the updated code.
  chrome.tabs.query({}).then(tabs => { for (const tab of tabs) if (tab.id) report(tab.id, ""); });
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({id: "login", title: "Fill login with Vault", contexts: ["editable"]});
    chrome.contextMenus.create({id: "code", title: "Fill verification code with Vault", contexts: ["editable"]});
    chrome.contextMenus.create({id: "card", title: "Fill card with Vault", contexts: ["editable"]});
    chrome.contextMenus.create({id: "choose", title: "Choose another Vault account", contexts: ["editable"]});
  });
  if (details.reason === "install") chrome.tabs.create({url: chrome.runtime.getURL("setup.html")});
});
chrome.action.onClicked.addListener(tab => fill(tab));
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.frameId && info.frameId !== 0) return report(tab.id, "Embedded login frames are not supported yet.");
  fill(tab, ["code", "card"].includes(info.menuItemId) ? info.menuItemId : "login", info.menuItemId === "choose");
});
chrome.commands.onCommand.addListener(async command => {
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  if (tab) fill(tab, command === "fill-code" ? "code" : "login", command === "choose-login");
});
chrome.tabs.onRemoved.addListener(id => { recent.delete(id); nextPassword.delete(id); changeStep1(() => step1.delete(id)); });
chrome.runtime.onMessage.addListener((message, sender) => {
  if (!["status.html", "inline-setup.html"].some(page => sender.url === chrome.runtime.getURL(page)) || message?.action !== "retry") return;
  chrome.tabs.query({active: true, currentWindow: true}).then(([tab]) => { if (tab) fill(tab); });
});

function report(tabId, message) {
  chrome.action.setBadgeText({tabId, text: ""});
  chrome.action.setTitle({tabId, title: message || "Fill with Vault"});
  if (message) chrome.action.setPopup({tabId, popup: "status.html"});
  else inlineReady().then(enabled => chrome.action.setPopup({tabId, popup: enabled ? "" : "inline-setup.html"}));
}
async function native(request) {
  // Retry read-only probes only. A lost fill/save/passkey reply must never cause
  // another credential release, write, or biometric prompt.
  const attempts = ["ping", "status"].includes(request.mode) ? 3 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    try { return await nativeOnce(request); }
    catch (error) {
      if (attempt + 1 === attempts) throw error;
      await new Promise(resolve => setTimeout(resolve, [500, 1500][attempt]));
    }
  }
}
function nativeOnce(request) {
  return new Promise((resolve, reject) => {
    const port = chrome.runtime.connectNative(host);
    let finished = false;
    const finish = (error, response) => {
      if (finished) return;
      finished = true; clearTimeout(timeout); port.disconnect();
      error ? reject(error) : resolve(response);
    };
    const timeout = setTimeout(() => finish(new Error("Vault timed out. Click Vault to try again.")), ["ping", "status"].includes(request.mode) ? 12000 : 120000);
    port.onMessage.addListener(response => finish(null, response));
    port.onDisconnect.addListener(() => {
      const missing = chrome.runtime.lastError;
      finish(nativeConnectionError(missing));
    });
    port.postMessage(request);
  });
}
function nativeConnectionError(error) {
  return new Error(error?.message ? `Vault connection interrupted: ${error.message}` : "Vault connection closed. Trying again is safe; Chrome does not need to restart.");
}
// `step` is the first step an automatic password fill continues.
async function fill(tab, forcedMode, choose = false, expectedDocumentID, step = null) {
  if (!tab?.id || busyNow()) return false;
  const lock = busyLock = {since: Date.now()};
  closeInline(tab.id, undefined, true);
  let response, filledLoginDocument;
  try {
    const url = new URL(tab.url);
    if (url.protocol !== "https:" || url.username || url.password) throw new Error("Vault fills HTTPS websites only.");
    const [inspection] = await fieldScript({target: {tabId: tab.id, frameIds: [0]},
      func: pageFields, args: [forcedMode ? `inspect-${forcedMode}` : "inspect", tab.url, null]});
    if (!inspection?.documentId || inspection.result?.error) throw new Error(inspection?.result?.error || "Cannot access this page.");
    if (expectedDocumentID && inspection.documentId !== expectedDocumentID) throw new Error("The page changed before code filling.");
    const mode = forcedMode || inspection.result.mode;
    const selected = step ? null : await recent.get(tab.id);
    // Cards belong to no website, so a recent login never ranks or selects one.
    const last = step ? step.itemID ?? null
      : !choose && mode !== "card" && selected?.origin === url.origin && Date.now() - selected.time < 300000 ? selected.itemID : null;
    const id = crypto.randomUUID();
    report(tab.id, "");
    // A native card chooser needs only the canonical receiving origin, including its port.
    response = await native({version: 1, id, url: mode === "card" ? url.origin : tab.url, mode: expectedDocumentID ? `automatic-${mode}` : mode, recentItemID: last, choose, allowUnlock: !expectedDocumentID,
      ...(step?.username ? {usernameHint: step.username} : {})});
    if (response?.id === id && response.status === "locked") throw new Error(mode === "card" ? "Unlock Vault to fill this card." : mode === "code" ? "Unlock Vault to fill this code." : "Unlock Vault to continue this login.");
    if (response?.id !== id || response?.status !== "ok") throw new Error(response?.message || "Filling cancelled.");
    const current = await chrome.tabs.get(tab.id);
    if (!current.active || current.url !== tab.url) throw new Error("The tab changed. Click Vault again on the intended page.");
    if (step) {
      const active = await activeStep1(tab.id, url.origin);
      if (!active || active.itemID !== step.itemID || active.username !== step.username) throw new Error("The login account changed. Choose a login.");
    }
    if (step?.username ? !sameUsername(response.credential?.username, step.username) : expectedDocumentID && response.itemID !== last)
      throw new Error("The login account changed. Choose a login.");
    const source = {tabId: tab.id, documentId: inspection.documentId, url: tab.url, mode};
    const outcome = await applyCredential(source, response, Boolean(step));
    if (mode === "login") filledLoginDocument = inspection.documentId;
    if (outcome.feedback) showFeedback(source, outcome.feedback);
    return true;
  } catch (error) {
    const message = error instanceof Error ? error.message : "Vault could not fill this page.";
    log.record(expectedDocumentID ? "automatic-fill" : "fill", message);
    // Nobody asked for an automatic password. If the page got none, its picker opens instead.
    if (step && !error?.delivered) return false;
    if (await inlineReady()) {
      chrome.tabs.sendMessage?.(tab.id, {action: "show-feedback", message},
        expectedDocumentID ? {documentId: expectedDocumentID} : undefined).catch(() => {});
      // Keep the toolbar action usable; feedback belongs beside the field.
      report(tab.id, "");
    } else { report(tab.id, message); }
    return false;
  } finally {
    response = undefined;
    if (busyLock === lock) busyLock = null;
    if (filledLoginDocument) inspectCodeAfterLogin(tab.id);
  }
}

// Fill, commit the account reference, then submit in a separate operation bound
// to that same Chrome document. Navigation can never outrun the account hint.
async function applyCredential(source, response, automaticPassword = false, replacement = null) {
  const submissionToken = crypto.randomUUID();
  const target = {tabId: source.tabId, documentIds: [source.documentId]};
  await pageScript({target, files: fieldScripts});
  let outcome;
  try {
    const [result] = await pageScript({target, func: pageFields, args: [source.mode, source.url, response.credential,
      {submissionToken, automaticPassword, ...replacement}]});
    outcome = result?.result;
  } catch (error) {
    // The page may have the password and be gone, or be too slow to tell. Never send it twice.
    if (automaticPassword) await endStep1(source.tabId);
    throw error;
  }
  if (outcome?.superseded) return {superseded: true};
  if (!outcome?.filled) {
    const delivered = outcome?.delivered === true;
    // Without an answer the page may have the password.
    if (automaticPassword && (delivered || !outcome)) await endStep1(source.tabId);
    throw Object.assign(new Error(outcome?.error || "The form changed. Choose a login again."), {delivered});
  }
  if (source.mode === "login") {
    const hint = {origin: new URL(source.url).origin, itemID: response.itemID, time: Date.now()};
    await recent.set(source.tabId, hint);
    await changeStep1(() => step1.delete(source.tabId)); // The pick replaces a typed username.
    if (outcome.loginStage === "username") {
      await nextPassword.set(source.tabId, hint);
      await allowPasswordAttempt(source.tabId);
    } else if (outcome.loginStage === "password") await nextPassword.delete(source.tabId);
  }
  if (outcome.transitioned) return {};
  // Payment forms are never submitted for the user.
  if (outcome.canSubmit === true && source.mode !== "card") {
    await liveDocument(source);
    const [submitted] = await fieldScript({target: {tabId: source.tabId, documentIds: [source.documentId]},
      func: pageFields, args: ["submit-login", source.url, {submissionToken}]});
    if (!submitted?.result?.submitted) return {feedback: submitted?.result?.error || "Filled. Submit the form to continue."};
  } else if (outcome.canSubmit === false) return {feedback: "Filled. Submit the form to continue."};
  return {};
}
async function showFeedback(source, message) {
  if (await inlineReady()) chrome.tabs.sendMessage?.(source.tabId, {action: "show-feedback", message}, {documentId: source.documentId}).catch(() => {});
  else report(source.tabId, message);
}

// Inline account labels are returned only to an extension-origin iframe.
// Tokens contain no metadata and bind a single iframe to the original top document.
const inlineSessions = new Map();
const inlineScripts = ["detector.js", "form-policy.js", "inline.js"];
const automaticAttempts = new Set();
const pendingAutomatic = new Set();
const extensionOrigin = chrome.runtime.getURL("").replace(/\/$/, "");
let inlineConfiguration;
function configureInline() {
  if (!inlineConfiguration) inlineConfiguration = performInlineConfiguration().finally(() => { inlineConfiguration = null; });
  return inlineConfiguration;
}
async function performInlineConfiguration() {
  try {
    const enabled = await readInlinePermission();
    chrome.action.setPopup({popup: enabled ? "" : "inline-setup.html"});
    const registered = await chrome.scripting.getRegisteredContentScripts({ids: ["vault-inline"]});
    if (!enabled && registered.length) await chrome.scripting.unregisterContentScripts({ids: ["vault-inline"]});
    if (enabled && !registered.length) await chrome.scripting.registerContentScripts([{
      id: "vault-inline", matches: ["https://*/*"], js: inlineScripts, runAt: "document_idle", allFrames: false,
      persistAcrossSessions: true
    }]);
    if (enabled && registered.length && registered[0].js?.join(",") !== inlineScripts.join(",")) {
      await chrome.scripting.updateContentScripts?.([{id: "vault-inline", js: inlineScripts}]);
    }
    await configureCardFrames(enabled);
    await configureBrowserFeatures(enabled);
    // Registering a script does not run it in already-open documents. Activate
    // the current page immediately after permission/update; no reload required.
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab.id) continue;
      report(tab.id, "");
      if (enabled && tab.active) await activateInline(tab.id);
    }
    return {enabled, registered: enabled};
  } catch (error) {
    log.record("setup", error);
    return {enabled: inlineEnabled, error: "Could not activate suggestions. Reload this login page, then focus the field."};
  }
}
chrome.permissions?.onAdded.addListener(configureInline);
chrome.permissions?.onRemoved.addListener(() => { closeInline(); configureInline(); });
configureInline();

// Card fields in payment provider frames (security-review/64). frame.js runs in every
// HTTPS frame below the top frame; it stays silent until the user presses or tabs into
// a card field there. No matchOriginAsFallback: about:blank and srcdoc frames share
// their parent's document and the top frame's detector already reaches same-origin ones.
const cardFrameScript = {id: "vault-card-frames", matches: ["https://*/*"], js: ["detector.js", "frame.js"],
  runAt: "document_idle", allFrames: true, persistAcrossSessions: true};
async function configureCardFrames(enabled) {
  const registered = await chrome.scripting.getRegisteredContentScripts({ids: [cardFrameScript.id]});
  if (!enabled) { if (registered.length) await chrome.scripting.unregisterContentScripts({ids: [cardFrameScript.id]}); return; }
  if (!registered.length) await chrome.scripting.registerContentScripts([cardFrameScript]);
}
const browserScripts = ["form-policy.js", "browser-content.js"];
async function activateInline(tabId) {
  if (!await inlineReady()) return;
  const tab = await chrome.tabs.get(tabId);
  if (!tab.active || !tab.url?.startsWith("https://")) return;
  try { await pageScript({target: {tabId, frameIds: [0]}, files: inlineScripts}); } catch {}
  try { await pageScript({target: {tabId, allFrames: true}, files: ["detector.js", "frame.js"]}); } catch {}
  try {
    await pageScript({target: {tabId, frameIds: [0]}, files: browserScripts});
    await pageScript({target: {tabId, frameIds: [0]}, world: "MAIN", files: ["passkeys-main.js"]});
  } catch {}
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["setup.html", "inline-setup.html"].some(page => sender.url === chrome.runtime.getURL(page)) || message?.action !== "configure-inline") return;
  configureInline().then(reply); return true;
});
// A submission can replace its document before this runs, so the live document is not
// required. The browser's own sender origin must still be the tab's exact origin.
chrome.runtime.onMessage.addListener((message, sender) => {
  if (message?.action !== "remember-step1-username") return;
  const {username} = message, tabId = sender.tab?.id;
  if (!tabId || sender.frameId !== 0 || !sender.documentId || !sender.origin?.startsWith("https://") || !validStep1Username(username) || !Number.isFinite(message.time)) return;
  // The five minutes began with the user's submission, however long this took to arrive.
  const time = Math.min(message.time, Date.now());
  changeStep1(async () => {
    if (!await inlineReady() || originOf((await chrome.tabs.get(tabId)).url) !== sender.origin || step1Expired(time)) return;
    // The typed account replaces an earlier pick; its password must not follow.
    await nextPassword.delete(tabId); await recent.delete(tabId);
    await allowPasswordAttempt(tabId);
    await step1.set(tabId, {origin: sender.origin, username, time});
  });
});
function originOf(url) { try { return new URL(url).origin; } catch { return null; } }
function inspectCodeAfterLogin(tabId) {
  // Navigation may have replaced the submitting document while the worker was
  // busy. This metadata-free nudge rechecks the current top frame; any request
  // it emits still passes the document, origin and pending-account guards.
  chrome.tabs.sendMessage?.(tabId, {action: "inspect-code"}, {frameId: 0}).catch(() => {});
}
function setInteractive(session, active) {
  if (Boolean(session.interactive) === active) return;
  session.interactive = active;
  if (active) {
    // An inline unlock or selection takes over from conditional mediation.
    for (const [token, offer] of passkeyOffers) {
      if (offer.tabId === session.tabId && !offer.explicit) closePasskeyOffer(token);
    }
  }
  chrome.tabs.sendMessage(session.tabId, {action: "inline-unlock", token: session.token, active},
    {documentId: session.documentId}).catch(() => {});
}
function interactiveInline(tabId) {
  return [...inlineSessions.values()].some(session => session.tabId === tabId && session.interactive);
}
function closeInline(tabId, except, passive = false) {
  for (const [token, session] of inlineSessions) {
    if (passive && session.interactive) continue;
    if ((tabId === undefined || session.tabId === tabId) && token !== except) destroyInline(token);
  }
}
function destroyInline(token) {
  const session = inlineSessions.get(token);
  if (!session) return;
  inlineSessions.delete(token); clearTimeout(session.timeout); clearTimeout(session.lockPoll); clearTimeout(session.nativeTimer);
  session.native?.disconnect(); session.picker?.disconnect();
  chrome.tabs.sendMessage?.(session.tabId, {action: "dismiss-inline", token}, {documentId: session.documentId}).catch(() => {});
  if (session.frame) chrome.tabs.sendMessage?.(session.tabId, {action: "vault-frame-reset"}, {documentId: session.frame.documentId}).catch(() => {});
}
async function liveDocument(session) {
  const current = await chrome.tabs.get(session.tabId);
  if (!current.active || current.url !== session.url) throw new Error("The tab changed. Focus the field again.");
  const [result] = await pageScript({target: {tabId: session.tabId, documentIds: [session.documentId]},
    func: expected => window === window.top && location.href === expected, args: [session.url]});
  if (result?.result !== true) throw new Error("The page changed. Focus the field again.");
  return current;
}
async function trustedContent(sender) {
  if (!await inlineReady()) return null;
  if (!sender.tab?.id || sender.frameId !== 0 || !sender.documentId || !sender.url) return null;
  // Chrome's sender URL can retain the document's initial URL after an SPA
  // route change. Read the current tab URL, then verify it inside the original
  // document. Keep the authenticated sender origin as the security boundary.
  const initialURL = new URL(sender.url);
  const current = await chrome.tabs.get(sender.tab.id);
  const url = new URL(current.url);
  if (url.protocol !== "https:" || url.username || url.password ||
      sender.origin !== url.origin || initialURL.origin !== url.origin) return null;
  const session = {tabId: sender.tab.id, documentId: sender.documentId, url: current.url};
  await liveDocument(session);
  return session;
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["open-inline", "close-inline", "automatic-code", "automatic-login"].includes(message?.action)) return;
  (async () => {
    const source = await trustedContent(sender);
    if (!source) return reply({});
    if (message.action === "close-inline") {
      const session = inlineSessions.get(message.token);
      if (session?.tabId === source.tabId && session.documentId === source.documentId) destroyInline(message.token);
      return reply({});
    }
    if (message.action === "automatic-code" || message.action === "automatic-login") {
      if (interactiveInline(source.tabId)) return reply({});
      const isLogin = message.action === "automatic-login";
      const mode = isLogin ? "login" : "code";
      const key = `${mode}:${source.tabId}:${source.documentId}:${source.url}`;
      // A password continues only the first step of this login: a username-only fill, or the
      // username the user typed and submitted. A code continues only a filled login.
      const {origin} = new URL(source.url), step = await activeStep1(source.tabId, origin);
      if (isLogin ? !step : step || (await recent.get(source.tabId))?.origin !== origin) return reply({});
      if (automaticAttempts.has(key) || pendingAutomatic.has(key) || busyNow()) return reply({});
      pendingAutomatic.add(key);
      try {
        if (isLogin) {
          const [inspection] = await fieldScript({target: {tabId: source.tabId, documentIds: [source.documentId]},
            func: pageFields, args: ["inspect-password", source.url, null]});
          if (inspection?.result?.error) return reply({});
        }
        const attemptKey = `vault-${isLogin ? "login" : "otp"}-attempt:${source.tabId}`;
        const previous = (await chrome.storage?.session.get(attemptKey))?.[attemptKey];
        if (previous?.documentId === source.documentId) return reply({});
        const filled = await fill(await chrome.tabs.get(source.tabId), mode, false, source.documentId, isLogin ? step : null);
        if (filled) {
          automaticAttempts.add(key);
          await chrome.storage?.session.set({[attemptKey]: {documentId: source.documentId}});
        }
        return reply({filled});
      } finally { pendingAutomatic.delete(key); }
    }
    if (!["login", "code", "card"].includes(message.mode)) return reply({});
    if (interactiveInline(source.tabId)) return reply({});
    closeInline(source.tabId);
    const [inspection] = await fieldScript({target: {tabId: source.tabId, documentIds: [source.documentId]},
      func: pageFields, args: [`inspect-${message.mode}`, source.url, null]});
    if (inspection?.result?.error) return reply({});
    const token = crypto.randomUUID();
    const field = message.mode !== "login" ? null : message.field === "username" ? "username" : "password";
    inlineSessions.set(token, {...source, token, mode: message.mode, field,
      ...newQuery(field === "username" ? message.query : ""), edit: message.edit ?? 0,
      feedback: typeof message.feedback === "string" ? message.feedback.slice(0, 300) : null,
      timeout: setTimeout(() => destroyInline(token), 120000)});
    reply({token});
  })().catch(() => reply({}));
  return true;
});
// The login list follows the text in its username field.
// `revision` counts the user's edits; `queryRevision` is the edit `query` belongs to, which
// lags while the user is still typing. `listRevision` is the edit of the last request.
// `listing` is that request until its reply: one at a time, then only the newest text.
// Rows can be offered only while all three revisions are equal. `edit` is the content
// script's own number for the text; a pick carries it back to the page.
const maxQueryBytes = 256;
function boundedQuery(value) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) return "";
  // Native hosts refuse longer queries. Cut between characters, never inside one.
  const bytes = new Uint8Array(maxQueryBytes);
  const {written} = new TextEncoder().encodeInto(text, bytes);
  return new TextDecoder().decode(bytes.subarray(0, written));
}
function newQuery(text) { return {query: boundedQuery(text), revision: 0, queryRevision: 0, listRevision: 0, listing: false}; }
function followsUsername(session) { return session.mode === "login" && session.field === "username"; }
// The right of a pick in a username picker to replace the text it was made for.
function replacementFor(session, edit) {
  return followsUsername(session) ? {replaceUsernameToken: session.token, pickedEdit: edit} : null;
}
// Posts a request for new rows on the open list. One at a time; see `listing`.
function requestRows(session, request) {
  const port = session.native;
  session.listing = true; session.listRevision = session.revision;
  clearTimeout(session.nativeTimer);
  session.nativeTimer = setTimeout(() => {
    if (session.native === port) reconnectInline(session, new Error("Vault's browser host did not respond. Reconnecting…"));
  }, 12000);
  port.postMessage({version: 1, id: session.requestID, url: session.url, mode: "filter", choose: true, ...request});
}
// The user asked for every login of this host in a list narrowed to the step-1 username.
async function showAllLogins(session) {
  session.narrowed = false; session.offered = null;
  await verifyInline(session);
  if (inlineSessions.get(session.token) !== session || !session.native || session.listing) return;
  session.showAll = true; session.filtered = false;
  requestRows(session, {field: session.field, showAll: true});
}
function dropPick(session) {
  if (!session.selected) return;
  if (session.selectionSent) {
    // Vault already has this pick. Ending the request is the only way to withdraw it; its
    // reply then has no port to arrive on. The newest text needs a new list.
    const port = session.native;
    session.native = null; session.relist = true;
    clearTimeout(session.nativeTimer);
    port?.disconnect();
  }
  session.selected = session.selectionSent = false; session.selectedID = null;
  setInteractive(session, false);
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["invalidate-inline", "filter-inline"].includes(message?.action)) return;
  // Synchronous: a click handled after this message must find the old rows gone. The session
  // was opened by this exact document, and a changed document or address ends it.
  const session = inlineSessions.get(message.token);
  if (session && followsUsername(session) && sender.tab?.id === session.tabId && sender.frameId === 0 &&
      sender.documentId === session.documentId && sender.origin === new URL(session.url).origin) {
    session.revision++; session.offered = null; session.edit = message.edit ?? 0;
    dropPick(session);
    session.picker?.postMessage({status: "filtering"});
    if (message.action === "filter-inline") {
      session.query = boundedQuery(message.query); session.queryRevision = session.revision;
      if (session.relist && !session.native && !session.starting) relistInline(session); else sendFilter(session);
    }
  }
  reply({});
});
// Lists the newest text on a new native request, never with an unlock.
async function relistInline(session) {
  session.starting = true;
  try { await startInline(session, false, false); }
  catch (error) { reconnectInline(session, error); }
  finally { session.starting = false; }
}
function sendFilter(session) {
  // A list that is still loading, or a reply on its way, sends the newest text afterwards.
  if (!session.native || session.listing || session.selected || session.queryRevision !== session.revision ||
      session.listRevision === session.revision) return;
  session.filtered = true;
  requestRows(session, {query: session.query});
}
chrome.runtime.onConnect?.addListener(port => {
  if (!port.name.startsWith("vault-inline:")) return;
  const token = port.name.slice("vault-inline:".length);
  const session = inlineSessions.get(token);
  const sender = port.sender;
  if (!session || session.picker || sender?.tab?.id !== session.tabId || !(sender.frameId > 0) ||
      !sender.documentId || sender.origin !== extensionOrigin || sender.url !== chrome.runtime.getURL(`picker.html#${token}`)) {
    port.disconnect(); return;
  }
  session.picker = port;
  if (session.feedback) port.postMessage({status: "error", message: session.feedback});
  port.onDisconnect.addListener(() => destroyInline(token));
  port.onMessage.addListener(message => {
    if (inlineSessions.get(token) !== session) return;
    if (message?.action === "resize" && Number.isFinite(message.height)) {
      // The page's content script limits it to the visible space beside the field.
      const height = Math.max(40, message.height);
      chrome.tabs.sendMessage(session.tabId, {action: "resize-inline", token, height}, {documentId: session.documentId}).catch(() => {});
      return;
    }
    if (message?.action === "close") return destroyInline(token);
    if (["unlock", "load"].includes(message?.action) && !session.starting && !session.interactive) {
      // An existing same-document passkey attempt already owns its native
      // panel. A login-field Unlock must not open a second authentication panel.
      const offer = message.action === "unlock" && session.mode === "login" ?
        [...passkeyOffers.values()].find(o => o.explicit && o.tabId === session.tabId &&
          o.documentId === session.documentId && o.url === session.url &&
          !o.closing && !o.unlocking && !o.selectedID && o.native) : null;
      const offerPort = offer?.native;
      // A trusted Unlock click starts a new attempt. The picker may have spent
      // most of its lifetime locked; its old expiry must not revoke Touch ID.
      if (message.action === "unlock") {
        clearTimeout(session.timeout);
        session.timeout = setTimeout(() => destroyInline(token), 120000);
      }
      // An explicit retry always replaces the old capability/port, even if its
      // disconnect event has not arrived yet. Never reuse an offered selection.
      setInteractive(session, message.action === "unlock");
      session.generation = (session.generation ?? 0) + 1;
      const previous = session.native; session.native = null;
      clearTimeout(session.nativeTimer);
      session.responseSequence = (session.responseSequence ?? 0) + 1;
      previous?.disconnect(); session.offered = null; session.selected = session.selectionSent = false; session.selectedID = null;
      session.starting = true; clearTimeout(session.lockPoll); session.reconnectCount = 0;
      verifyInline(session).then(async () => {
        if (!offer) return startInline(session, message.action === "unlock");
        await liveDocument(offer);
        // Recheck after validation: never revive an aborted/replaced native panel.
        if (inlineSessions.get(token) !== session || passkeyOffers.get(offer.token) !== offer ||
            offer.native !== offerPort || offer.closing || offer.unlocking || offer.selectedID) throw new Error("The passkey request changed. Try again.");
        offer.unlocking = true;
        destroyInline(token);
        offer.panel?.refresh();
      }).catch(error => inlineError(session, error))
        .finally(() => { session.starting = false; });
    }
    if (message?.action === "show-all" && session.narrowed && session.offered && session.native && !session.listing && !session.selected) {
      showAllLogins(session).catch(error => inlineError(session, error));
    }
    if (message?.action === "select" && session.offered?.has(message.itemID) && session.native && !session.selected) {
      setInteractive(session, true);
      session.selected = true; session.selectedID = message.itemID;
      const {revision} = session;
      verifyInline(session).then(() => {
        if (inlineSessions.get(token) !== session || session.revision !== revision) return;
        session.selectionSent = true;
        session.native.postMessage({version: 1, id: session.requestID,
          url: session.url, mode: "select", choose: true, selectedItemID: message.itemID});
      }).catch(error => inlineError(session, error));
    }
  });
});
async function verifyInline(session) {
  await liveDocument(session);
  if (session.frame) await liveFrame(session);
  const result = await tabMessage(session.tabId, {action: "verify-inline", token: session.token}, {documentId: session.documentId});
  if (result?.visible !== true || inlineSessions.get(session.token) !== session) throw new Error("Focus the field again to use Vault.");
}
function inlineError(session, error) {
  setInteractive(session, false);
  log.record("inline", error);
  clearTimeout(session.lockPoll); clearTimeout(session.nativeTimer);
  const nativePort = session.native; session.native = null; session.offered = null; session.selected = session.selectionSent = false;
  nativePort?.disconnect();
  if (inlineSessions.get(session.token) !== session) return;
  try { session.picker?.postMessage({status: "error", message: error?.message || "Vault could not fill this page. Try again."}); } catch {}
}
function reconnectInline(session, error) {
  const selected = session.selected;
  inlineError(session, error);
  // Never replay a credential selection or a biometric/unlock request. Recovery
  // asks only for metadata from the existing session and revalidates the page.
  if (selected || inlineSessions.get(session.token) !== session) return;
  const delays = [500, 1500, 4000, 10000, 30000];
  const count = session.reconnectCount ?? 0;
  session.reconnectCount = count + 1;
  session.lockPoll = setTimeout(async () => {
    if (inlineSessions.get(session.token) !== session || session.native || session.starting) return;
    session.starting = true;
    try { await startInline(session, false, false); }
    catch (failure) { reconnectInline(session, failure); }
    finally { session.starting = false; }
  }, delays[Math.min(count, delays.length - 1)]);
}
function inlineLocked(session) {
  setInteractive(session, false);
  const port = session.native;
  session.native = null; session.offered = null; session.selected = session.selectionSent = false; session.selectedID = null;
  port?.disconnect();
  if (inlineSessions.get(session.token) !== session) return;
  session.picker.postMessage({status: "locked"});
  clearTimeout(session.lockPoll);
  session.lockPoll = setTimeout(() => checkSharedUnlock(session), [2000, 5000, 15000, 30000][Math.min(session.lockPollCount ?? 0, 3)]);
  session.lockPollCount = (session.lockPollCount ?? 0) + 1;
}
async function checkSharedUnlock(session) {
  if (inlineSessions.get(session.token) !== session || session.native || session.starting) return;
  const {generation, native: port} = session;
  const current = () => inlineSessions.get(session.token) === session && session.generation === generation &&
    session.native === port && !session.starting;
  try {
    await liveDocument(session);
    if (!current()) return;
    const id = crypto.randomUUID();
    const result = await native({version: 1, id, url: session.url, mode: "status", choose: false, allowUnlock: false});
    if (!current()) return;
    if (result.id !== id) throw new Error("Invalid Vault response.");
    if (result.status === "unlocked") {
      session.starting = true;
      try { await startInline(session, false); } finally { session.starting = false; }
    } else if (result.status === "locked") {
      session.lockPoll = setTimeout(() => checkSharedUnlock(session), [2000, 5000, 15000, 30000][Math.min(session.lockPollCount ?? 0, 3)]);
      session.lockPollCount = (session.lockPollCount ?? 0) + 1;
    } else throw new Error(result.message || "Vault is unavailable.");
  } catch (error) { if (current()) reconnectInline(session, error); }
}
async function startInline(session, allowUnlock = false, tryRecent = true) {
  if (busyNow()) throw new Error("Finish the current Vault request first.");
  session.relist = false;
  clearTimeout(session.lockPoll);
  await verifyInline(session);
  closeInline(session.tabId, session.token, true);
  const {origin} = new URL(session.url);
  const step = await activeStep1(session.tabId, origin);
  const selected = await recent.get(session.tabId);
  if (inlineSessions.get(session.token) !== session) return;
  const last = session.mode !== "card" && selected?.origin === origin && Date.now() - selected.time < 300000 ? selected.itemID : null;
  // A password list follows step 1 of this login: the submitted username, or Vault's pick.
  const follows = session.field === "password" ? step : null;
  session.automaticItemID = tryRecent && session.mode === "code" && !step ? last : null;
  if (session.automaticItemID) {
    // Explicit unlock continues the login account already chosen in this exact
    // tab/origin. Native matching is rechecked; never infer a different account.
    session.selected = true; session.selectedID = session.automaticItemID;
    session.offered = new Set([session.automaticItemID]);
  }
  if (inlineSessions.get(session.token) !== session) return;
  const generation = session.generation = (session.generation ?? 0) + 1;
  const port = chrome.runtime.connectNative(host);
  session.native = port; session.requestID = crypto.randomUUID();
  session.listing = true; session.listRevision = session.queryRevision; session.filtered = false;
  session.nativeTimer = setTimeout(() => {
    if (session.native === port) reconnectInline(session, new Error("Vault's browser host did not respond. Reconnecting…"));
  }, allowUnlock ? 120000 : 12000);
  port.onDisconnect.addListener(() => {
    const error = chrome.runtime.lastError;
    if (error) console.warn("Vault native host disconnected:", error.message);
    if (session.native === port) reconnectInline(session, nativeConnectionError(error));
  });
  port.onMessage.addListener(response => {
    (async () => {
      if (inlineSessions.get(session.token) !== session || session.native !== port) return;
      if (response.status !== "icon") clearTimeout(session.nativeTimer);
      if (response.id !== session.requestID) throw new Error("Invalid Vault response.");
      if (response.status === "transport-error") {
        reconnectInline(session, new Error(response.message || "Vault browser listener is unavailable.")); return;
      }
      const {revision, edit} = session;
      if (response.status === "icon") {
        // An icon that belongs to a list the user has typed past.
        if (session.listing || session.listRevision !== revision) return;
        await liveDocument(session);
        if (inlineSessions.get(session.token) === session && session.native === port && session.revision === revision &&
            session.offered?.has(response.iconItemID) && typeof response.iconData === "string" &&
            response.iconData.length <= 16000 && /^[A-Za-z0-9+/]+={0,2}$/.test(response.iconData)) {
          session.picker.postMessage({status: "icon", itemID: response.iconItemID, data: response.iconData});
        }
        return;
      }
      const responseSequence = (session.responseSequence ?? 0) + 1;
      session.responseSequence = responseSequence;
      const listed = session.listing && response.status === "suggestions" && Array.isArray(response.suggestions);
      if (listed) {
        session.listing = false;
        if (session.listRevision !== revision) {
          // The user typed on. Never show or offer these rows; ask for the newest text,
          // now or as soon as it arrives.
          setInteractive(session, false); session.reconnectCount = 0;
          sendFilter(session); return;
        }
      }
      // The host closes its pipe after a final reply. Claim that reply before
      // yielding, so normal EOF cannot race credential validation.
      if (response.status === "ok" || response.status === "locked" || session.automaticItemID) session.native = null;
      await liveDocument(session);
      if (inlineSessions.get(session.token) !== session || session.responseSequence !== responseSequence) return;
      // The user typed during that check. These rows, or this pick, are obsolete; the filter
      // for the new text follows.
      if (response.status !== "locked" && session.revision !== revision) {
        if (listed) setInteractive(session, false);
        return;
      }
      if (response.status === "locked") {
        session.reconnectCount = 0;
        port.disconnect(); inlineLocked(session);
      } else if (session.automaticItemID && response.status !== "ok") {
        port.disconnect();
        session.automaticItemID = null; session.offered = null; session.selected = false; session.selectedID = null;
        // Missing/invalid OTP falls back to choices in the same unlocked app.
        // Cancellation remains locked and never opens another biometric prompt.
        await startInline(session, false, false);
      } else if (listed) {
        setInteractive(session, false);
        session.reconnectCount = 0;
        session.narrowed = session.field === "password" && response.narrowed === true;
        session.offered = new Set(response.suggestions.map(item => item.id));
        const recipient = session.mode === "card" ? new URL(session.frame?.origin ?? session.url).host : undefined;
        session.picker.postMessage({status: "suggestions", mode: session.mode, recipient, suggestions: response.suggestions,
          ...(Number.isInteger(response.totalCount) ? {totalCount: response.totalCount} : {}),
          ...(session.narrowed ? {narrowed: true} : {}),
          ...(session.filtered ? {filterUpdate: true} : {})});
      } else if (response.status === "ok" && session.selected && session.offered?.has(response.itemID) && response.itemID === session.selectedID) {
        // Detach before the host's normal EOF so it cannot replace success with an error.
        session.native = null;
        const outcome = session.frame ? await applyFrameCard(session, response)
          : await applyCredential(session, response, false, replacementFor(session, edit));
        if (outcome.superseded) return;
        report(session.tabId, ""); destroyInline(session.token);
        if (session.mode === "login") inspectCodeAfterLogin(session.tabId);
        if (outcome.feedback) showFeedback(session, outcome.feedback);
      } else throw new Error(response.message || "Filling cancelled.");
    })().catch(error => {
      if (session.generation === generation && (session.native === port || !session.native)) inlineError(session, error);
    });
  });
  port.postMessage({version: 1, id: session.requestID, url: session.url,
    mode: session.automaticItemID ? "automatic-code" : `list-${session.mode}`,
    recentItemID: follows?.itemID ?? last, choose: !session.automaticItemID, allowUnlock,
    ...(session.field ? {field: session.field} : {}), ...(follows?.username ? {usernameHint: follows.username} : {}),
    // Without a step 1, a recent account only marks its row; it hides no other login.
    ...(session.field === "password" && (session.showAll || !follows) ? {showAll: true} : {}),
    ...(followsUsername(session) && session.query ? {query: session.query} : {})});
}
chrome.tabs.onActivated?.addListener(info => {
  activateInline(info.tabId).catch(() => {});
  for (const session of inlineSessions.values()) if (!session.interactive && session.tabId !== info.tabId) destroyInline(session.token);
});
chrome.tabs.onUpdated?.addListener((tabId, change, tab) => {
  if (change.status !== "loading" && !change.url) return;
  closeInline(tabId); report(tabId, "");
  // Another origin in this tab ends the sign-in, also when the user comes back.
  changeStep1(() => step1.get(tabId, originOf(change.url ?? tab?.url)));
});
chrome.tabs.onRemoved.addListener(tabId => {
  closeInline(tabId); frameTabs.delete(tabId);
  chrome.storage?.session.remove([`vault-otp-attempt:${tabId}`, `vault-login-attempt:${tabId}`]);
  for (const key of automaticAttempts) if (key.startsWith(`login:${tabId}:`) || key.startsWith(`code:${tabId}:`)) automaticAttempts.delete(key);
});

// Card fields in payment provider frames (security-review/64).
// A frame reports a card field's role and box after the user's own press or Tab
// there. The picker opens in the top document with every protection of note 58.
// A pick fills: the frame of the gesture, other frames of that frame's origin in
// this tab, including the top section only if it shares that origin. Never a
// frame of another origin, never another tab. Messages go through this worker with
// explicit frame or document ids; nothing goes through window.postMessage.
const frameTabs = new Map();
function trustedFrame(sender) {
  if (!sender.tab?.id || !Number.isInteger(sender.frameId) || sender.frameId <= 0 || !sender.documentId || !sender.url) return null;
  let url;
  try { url = new URL(sender.url); } catch { return null; }
  if (url.protocol !== "https:" || url.username || url.password || sender.origin !== url.origin) return null;
  return {tabId: sender.tab.id, frameId: sender.frameId, documentId: sender.documentId, origin: url.origin, url: sender.url};
}
// Runs in every frame of the tab. The user's press or Tab put focus in the field, so
// every ancestor document has the frame element on the path to it as activeElement.
// Each frame answers whether it holds focus, its depth below the top, and (if focus is
// in a child frame) where that frame's content box sits in its viewport. Geometry only.
function focusPath() {
  let el = document.activeElement;
  while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
  const depth = window === window.top ? 0 : location.ancestorOrigins?.length;
  const box = frame => {
    const rect = frame.getBoundingClientRect(), css = getComputedStyle(frame);
    const scale = frame.offsetWidth > 0 ? rect.width / frame.offsetWidth : 1;
    return {scale, left: rect.left + (frame.clientLeft + (parseFloat(css.paddingLeft) || 0)) * scale,
      top: rect.top + (frame.clientTop + (parseFloat(css.paddingTop) || 0)) * scale};
  };
  const result = {focused: document.hasFocus(), depth: Number.isInteger(depth) ? depth : null, frame: false,
    name: window.name, url: location.href, children: []};
  if (el && (el.tagName === "IFRAME" || el.tagName === "FRAME") && el.getClientRects().length) Object.assign(result, {frame: true, ...box(el)});
  // Visible child frames by name and address. A parent's activeElement can lag a
  // moment behind a press that moved focus between two of its child frames.
  for (const child of [...document.querySelectorAll("iframe,frame")].slice(0, 50)) {
    if (child.getClientRects().length) result.children.push({name: child.name, src: child.src, ...box(child)});
  }
  return result;
}
// The child entry for a frame: a unique match by name, else by address.
function childEntry(children, frame) {
  const byName = frame.name ? children.filter(c => c.name === frame.name) : [];
  if (byName.length === 1) return byName[0];
  const bySource = children.filter(c => c.src === frame.url);
  return bySource.length === 1 ? bySource[0] : null;
}
// The proof script (Scripts/chrome-card-frames-proof.mjs) may set this array to see why
// a frame request was refused. Reasons only; nothing from the page.
const frameDebug = reason => { try { globalThis.__vaultProofDebug?.push?.(reason); } catch { /* never */ } };
const finiteBox = box => box && ["left", "top", "width", "height"].every(key => Number.isFinite(box[key]) && Math.abs(box[key]) < 100000) &&
  box.width > 0 && box.height > 0;
// The focused frame's ancestors, nearest first, each with its child frame's offset.
// Exactly one focused frame per depth from the top down to the gesture frame; else null.
async function framePath(frame) {
  const results = await pageScript({target: {tabId: frame.tabId, allFrames: true}, func: focusPath});
  const own = results.find(r => r.frameId === frame.frameId && r.documentId === frame.documentId)?.result;
  if (!own?.focused || !Number.isInteger(own.depth) || own.depth < 1 || own.depth > 8) return null;
  const path = [];
  let below = own;
  for (let depth = own.depth - 1; depth >= 0; depth--) {
    const at = results.filter(r => r.result?.focused && r.result.frame && r.result.depth === depth);
    if (at.length !== 1 || (depth === 0) !== (at[0].frameId === 0)) return null;
    // Place the frame below by its own name or address when its parent names it uniquely.
    const {left, top, scale} = childEntry(at[0].result.children ?? [], below) ?? at[0].result;
    if (![left, top, scale].every(Number.isFinite) || scale <= 0) return null;
    path.push({frameId: at[0].frameId, left, top, scale, child: {name: below.name, url: below.url}});
    below = at[0].result;
  }
  return path;
}
// The frame where a Tab's focus landed: focused, with no focused child frame. Focus
// reaches a frame in another process a moment after the key event, so look for up
// to 300 ms, and only for a frame other than the one that reported the Tab.
async function focusedLeaf(tabId, reporter) {
  for (let attempt = 0; attempt < 7; attempt++) {
    const results = await pageScript({target: {tabId, allFrames: true}, func: focusPath}).catch(() => []);
    const leaves = results.filter(r => r.result?.focused && !r.result.frame);
    if (leaves.length === 1 && leaves[0].frameId !== reporter) return {frameId: leaves[0].frameId, documentId: leaves[0].documentId};
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return null;
}
// A focus that arrived from another frame counts only with a trusted, uncancelled Tab
// reported within a second, after which the focus was in this very frame: a Tab that
// moved focus into a child frame of a frame on this field's focus path, or one that
// left a sibling frame of the same origin (split hosted fields).
async function pairedTab(frame, path) {
  const ancestors = path.map(step => step.frameId);
  for (let attempt = 0; attempt < 8; attempt++) {
    const now = Date.now();
    for (const report of frameTabs.get(frame.tabId) ?? []) {
      if (report.used || now - report.time > 1000 || report.frameId === frame.frameId ||
          !(report.into ? ancestors.includes(report.frameId) : report.origin === frame.origin)) continue;
      const landed = await report.landed;
      frameDebug(`tab report from ${report.frameId} into ${report.into} landed ${landed?.frameId ?? "nowhere"}; focus in ${frame.frameId}`);
      if (!report.used && landed?.frameId === frame.frameId && landed.documentId === frame.documentId) { report.used = true; return true; }
    }
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  return false;
}
async function liveFrame(session) {
  const [result] = await pageScript({target: {tabId: session.tabId, documentIds: [session.frame.documentId]},
    func: () => window !== window.top && self.origin});
  if (result?.result !== session.frame.origin) throw new Error("The payment form changed. Press the card field again.");
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["frame-tab", "frame-card", "frame-close", "frame-arrow"].includes(message?.action)) return;
  (async () => {
    if (!await inlineReady() || !sender.tab?.id) return reply({});
    if (message.action === "frame-tab") {
      let origin;
      try { origin = new URL(sender.url).origin; } catch { return reply({}); }
      if (sender.origin !== origin || !origin.startsWith("https://")) return reply({});
      const reports = (frameTabs.get(sender.tab.id) ?? []).filter(report => Date.now() - report.time < 2000).slice(-3);
      reports.push({frameId: sender.frameId, origin, into: message.into === true, time: Date.now(), used: false,
        landed: focusedLeaf(sender.tab.id, sender.frameId)});
      frameTabs.set(sender.tab.id, reports);
      return reply({});
    }
    const frame = trustedFrame(sender);
    if (!frame) return reply({});
    if (message.action !== "frame-card") {
      const session = [...inlineSessions.values()].find(s => s.tabId === frame.tabId && s.frame?.documentId === frame.documentId);
      if (session && message.action === "frame-close") destroyInline(session.token);
      if (session && message.action === "frame-arrow") chrome.tabs.sendMessage(session.tabId, {action: "focus-inline", token: session.token}, {documentId: session.documentId}).catch(() => {});
      return reply({});
    }
    if (!["press", "tab", "focus"].includes(message.kind) || !finiteBox(message.box)) return reply({});
    const tab = await chrome.tabs.get(frame.tabId);
    const top = new URL(tab.url);
    if (!tab.active || top.protocol !== "https:" || top.username || top.password) return reply({});
    // Up to the top's child frame: add each ancestor's offset of its focused child.
    // The top adds its own focused frame element's position live.
    let path = null;
    for (let attempt = 0; attempt < 3 && !path; attempt++) {
      if (attempt) await new Promise(resolve => setTimeout(resolve, 60));
      path = await framePath(frame);
    }
    if (!path) { frameDebug("no focus path"); return reply({}); }
    let box = {...message.box};
    for (const step of path.slice(0, -1)) {
      box = {left: step.left + box.left * step.scale, top: step.top + box.top * step.scale,
        width: box.width * step.scale, height: box.height * step.scale};
    }
    if (message.kind === "focus" && !await pairedTab(frame, path)) { frameDebug("focus without Tab"); return reply({}); }
    const [topDocument] = await pageScript({target: {tabId: frame.tabId, frameIds: [0]}, func: () => location.href});
    if (!topDocument?.documentId || topDocument.result !== tab.url) return reply({});
    const source = {tabId: frame.tabId, documentId: topDocument.documentId, url: tab.url};
    const [inspection] = await fieldScript({target: {tabId: frame.tabId, documentIds: [frame.documentId]},
      func: pageFields, args: ["inspect-card-frame", frame.url, null]});
    if (!inspection?.result?.roles?.length) { frameDebug("no card field"); return reply({}); }
    if (interactiveInline(frame.tabId)) return reply({});
    closeInline(frame.tabId);
    const token = crypto.randomUUID();
    const session = {...source, token, mode: "card", field: null, ...newQuery(""), feedback: null, frame,
      timeout: setTimeout(() => destroyInline(token), 120000)};
    inlineSessions.set(token, session);
    const shown = await tabMessage(frame.tabId, {action: "open-frame-inline", token, box, child: path.at(-1).child},
      {documentId: source.documentId}).catch(() => null);
    if (shown?.shown !== true) { frameDebug("top did not draw"); destroyInline(token); }
    reply({});
  })().catch(error => { log.record("inline", error); reply({}); });
  return true;
});
// Only the selected origin can receive card values. Inspect the top section for geometry.
async function applyFrameCard(session, response) {
  if (response.credential?.mode !== "card") throw new Error("Invalid fill response.");
  await liveDocument(session);
  const frames = await pageScript({target: {tabId: session.tabId, allFrames: true},
    func: () => ({origin: self.origin, url: location.href, top: window === window.top, name: window.name,
      depth: location.ancestorOrigins?.length ?? null})});
  // The top part: card fields and frame elements around the frame the picker is anchored to.
  const [topInspection] = await fieldScript({target: {tabId: session.tabId, documentIds: [session.documentId]},
    func: pageFields, args: ["inspect-card-top", session.url, null, {token: session.token}]});
  // A frame right below the top joins only if the section holds its element (same name or
  // address). Deeper frames cannot be placed; the duplicate rule below guards them.
  const section = Array.isArray(topInspection?.result?.frames) ? topInspection.result.frames : null;
  const inSection = f => !section || f.result.depth !== 1 ||
    section.some(el => (el.name && el.name === f.result.name) || (el.src && el.src === f.result.url));
  const own = frames.filter(f => f.frameId !== 0 && f.documentId && !f.result?.top &&
    f.result?.origin === session.frame.origin && f.result.url?.startsWith("https://") && new URL(f.result.url).origin === session.frame.origin &&
    (f.documentId === session.frame.documentId || inSection(f)));
  if (!own.some(f => f.documentId === session.frame.documentId)) throw new Error("The payment form changed. Press the card field again.");
  own.sort((a, b) => (b.documentId === session.frame.documentId) - (a.documentId === session.frame.documentId));
  const targets = [];
  for (const f of own) {
    const [result] = await fieldScript({target: {tabId: session.tabId, documentIds: [f.documentId]},
      func: pageFields, args: ["inspect-card-frame", f.result.url, null]});
    if (result?.result?.roles?.length) targets.push({documentId: f.documentId, url: f.result.url, roles: result.result.roles});
  }
  if (targets[0]?.documentId !== session.frame.documentId) throw new Error("The payment form changed. Press the card field again.");
  // The merchant may delimit the form but receives no fields (even the name)
  // unless it is the very same HTTPS origin disclosed in the picker.
  const topRoles = new URL(session.url).origin === session.frame.origin ? topInspection?.result?.roles ?? [] : [];
  const roles = [...targets.flatMap(t => t.roles), ...topRoles];
  // Two numbers, expiries or security codes mean two card forms: never guess.
  if (["cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc"].some(role => roles.filter(r => r === role).length > 1)) {
    throw new Error("This page has more than one card form. Fill it manually.");
  }
  if (!roles.includes("cc-number")) throw new Error("No card number field found. Fill this form manually.");
  let incomplete = false;
  for (const target of targets) {
    const [result] = await fieldScript({target: {tabId: session.tabId, documentIds: [target.documentId]},
      func: pageFields, args: ["card-frame", target.url, response.credential]});
    if (!result?.result?.filled) {
      if (target === targets[0]) throw new Error(result?.result?.error || "The payment form changed. Press the card field again.");
      incomplete = true;
    }
  }
  if (topRoles.length) {
    await liveDocument(session);
    const [result] = await fieldScript({target: {tabId: session.tabId, documentIds: [session.documentId]},
      func: pageFields, args: ["card-top", session.url, response.credential, {token: session.token}]});
    if (!result?.result?.filled) incomplete = true;
  }
  return incomplete ? {feedback: "Filled. Check the card fields before you pay."} : {};
}

// Browser operations carry no vault keys or OTP seeds. Save candidates remain
// only in the in-flight message/native confirmation; never in extension storage.
async function configureBrowserFeatures(enabled) {
  const ids = ["vault-browser-content", "vault-passkeys-main"];
  const registered = await chrome.scripting.getRegisteredContentScripts({ids});
  if (!enabled) { if (registered.length) await chrome.scripting.unregisterContentScripts({ids: registered.map(s => s.id)}); return; }
  const capture = registered.find(script => script.id === ids[0]);
  if (capture && capture.js?.join(",") !== browserScripts.join(",")) {
    await chrome.scripting.updateContentScripts([{id: capture.id, js: browserScripts}]);
  }
  const definitions = [
    {id: ids[0], js: browserScripts, world: "ISOLATED"},
    {id: ids[1], js: ["passkeys-main.js"], world: "MAIN"}
  ].filter(s => !registered.some(r => r.id === s.id)).map(s => ({...s, matches: ["https://*/*"],
    runAt: "document_start", allFrames: false, persistAcrossSessions: true}));
  if (definitions.length) await chrome.scripting.registerContentScripts(definitions);
}
// One native surface, owned by a live document and native port. Geometry grants no authority.
const nativePanels = new Set();
function watchPasskeyPanel(session, port, id, current, close) {
  let revision = 0, timer, last, stopped = false, pending = false, started = false;
  const valid = () => !stopped && current();
  const post = (mode, panel, confirmation) => {
    if (valid()) port.postMessage({version: 1, id, url: session.url, mode, choose: true, panel,
      ...(confirmation ? {confirmation} : {})});
  };
  // Only a real hide event invalidates a sample. A periodic refresh queued
  // alongside confirmation must never revoke that confirmation.
  let invalidation = 0, tail = Promise.resolve();
  function sample() {
    const next = tail.then(state);
    tail = next.catch(() => {});
    return next;
  }
  async function state() {
    if (!valid()) throw new Error("The request ended.");
    const tab = await chrome.tabs.get(session.tabId);
    if (tab.url !== session.url || (session.windowID !== undefined && tab.windowId !== session.windowID)) throw new Error("The tab changed.");
    session.windowID = tab.windowId;
    const [win, zoom] = await Promise.all([chrome.windows.get(tab.windowId), chrome.tabs.getZoom(tab.id)]);
    const [result] = await pageScript({target: {tabId: session.tabId, documentIds: [session.documentId]},
      func: (expected, zoom) => window === window.top && location.href === expected ?
        {inset: Math.max(0, window.outerHeight - window.innerHeight * zoom)} : null, args: [session.url, zoom]});
    if (!result?.result || !Number.isFinite(result.result.inset)) throw new Error("The document changed.");
    return {windowID: tab.windowId, tabID: tab.id, revision: ++revision,
      left: win.left, top: win.top, width: win.width, height: win.height,
      contentInset: Math.min(result.result.inset, win.height - 1),
      activeTab: tab.active, minimized: win.state === "minimized",
      visible: tab.active && win.focused && win.state !== "minimized"};
  }
  const panel = {
    session,
    async start(request) {
      try {
        const before = invalidation;
        last = await sample();
        if (!valid()) return;
        if (invalidation !== before) { last.visible = false; last.activeTab = false; }
        port.postMessage({...request, panel: last});
        started = true;
        panel.refresh();
      } catch { if (valid()) close(); }
    },
    hide(inactiveTab = false) {
      invalidation += 1;
      revision += 1;
      if (last && started) post("panel-state", last = {...last, revision, visible: false, activeTab: inactiveTab ? false : last.activeTab});
    },
    async refresh() {
      if (!valid() || !started || pending) return;
      pending = true;
      clearTimeout(timer);
      const before = invalidation;
      try {
        const next = await sample();
        if (!valid()) return;
        // An event which hid this panel during the await wins over the older read.
        if (invalidation === before) post("panel-state", last = next);
      } catch { if (valid()) close(); }
      finally {
        pending = false;
        if (valid()) timer = setTimeout(() => panel.refresh(), 500);
      }
    },
    async confirm(response) {
      if (!/^[a-f0-9-]{36}$/i.test(response.confirmation ?? "")) return close();
      try {
        const before = invalidation;
        const next = await sample();
        if (invalidation !== before) { next.visible = false; next.activeTab = false; }
        if (!valid()) return;
        post("panel-confirm", last = next, response.confirmation);
      } catch { if (valid()) close(); }
    },
    stop() { stopped = true; clearTimeout(timer); nativePanels.delete(panel); }
  };
  nativePanels.add(panel);
  return panel;
}
chrome.tabs.onActivated?.addListener(info => {
  for (const panel of nativePanels) {
    if (panel.session.windowID === info.windowId && panel.session.tabId !== info.tabId) panel.hide(true);
    panel.refresh();
  }
});
chrome.windows?.onFocusChanged?.addListener(() => {
  for (const panel of nativePanels) { panel.hide(); panel.refresh(); }
});
chrome.windows?.onBoundsChanged?.addListener(() => {
  for (const panel of nativePanels) panel.refresh();
});
chrome.tabs.onZoomChange?.addListener(() => {
  for (const panel of nativePanels) panel.refresh();
});
const browserOperations = new Map(), passwordSaves = new Map();
function cancelBrowserOperation(tabID) { browserOperations.get(tabID)?.finish({status: "cancelled"}); }
chrome.tabs.onUpdated?.addListener((id, change) => {
  if (change.status === "loading" || change.url) cancelBrowserOperation(id);
});
chrome.tabs.onRemoved.addListener(id => {
  cancelBrowserOperation(id);
  passwordSaves.get(id)?.finish({status: "cancelled"});
});
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["passkey", "cancel-passkey", "save-password"].includes(message?.action)) return;
  let operation;
  (async () => {
    if (message.action === "cancel-passkey") {
      const operation = browserOperations.get(sender.tab?.id);
      if (sender.frameId === 0 && operation && operation.documentId === sender.documentId && operation.requestID === message.requestID) operation.finish({status: "cancelled"});
      return reply({});
    }
    const saving = message.action === "save-password";
    if (saving ? typeof message.username !== "string" || typeof message.password !== "string" ||
        !message.password || message.username.length > 1024 || message.password.length > 4096 :
        !["create", "get"].includes(message.method) || typeof message.options !== "string" || message.options.length > 12000 ||
        !/^[a-f0-9-]{36}$/.test(message.requestID ?? "")) return reply({status: "cancelled"});
    const tabId = sender.tab?.id;
    const operations = saving ? passwordSaves : browserOperations;
    if (!tabId || sender.frameId !== 0 || !sender.documentId || operations.has(tabId)) return reply({status: "cancelled"});
    const mode = saving ? "save-password" : "passkey-" + message.method;
    let port;
    operation = {tabId, documentId: sender.documentId, mode, requestID: message.requestID, finish(result) {
      if (operations.get(tabId) !== operation) return;
      operations.delete(tabId); clearTimeout(timer); operation.panel?.stop(); port?.disconnect(); reply(result);
    }};
    const timer = setTimeout(() => operation.finish({status: "cancelled"}), 120000);
    // Reserve before validation so aborts during the first await take effect.
    operations.set(tabId, operation);
    const source = await trustedContent(sender);
    if (operations.get(tabId) !== operation) return;
    if (!source) return operation.finish({status: "cancelled"});
    Object.assign(operation, source);
    if (!saving) closeTabOffers(tabId);
    const id = crypto.randomUUID();
    port = chrome.runtime.connectNative(host);
    port.onDisconnect.addListener(() => {
      const error = chrome.runtime.lastError;
      if (!operation.responding) {
        if (error) { log.record(mode, nativeConnectionError(error)); showFeedback(source, nativeConnectionError(error).message); }
        operation.finish({status: "cancelled"});
      }
    });
    port.onMessage.addListener(response => {
      if (response.id !== id) return operation.finish({status: "cancelled"});
      if (response.status === "confirm" && operation.panel) return operation.panel.confirm(response);
      // Claim the result before the native host's ordinary EOF.
      operation.responding = true;
      if (saving) return operation.finish({status: response.status});
      liveDocument(source).then(() => operation.finish({status: response.status, passkey: response.passkey}))
        .catch(() => operation.finish({status: "cancelled"}));
    });
    const request = {version: 1, id, url: source.url, mode, choose: false, allowUnlock: true,
      ...(saving ? {save: {username: message.username, password: message.password}} : {passkeyOptions: message.options})};
    if (mode === "passkey-get") {
      operation.panel = watchPasskeyPanel(operation, port, id,
        () => browserOperations.get(source.tabId) === operation,
        () => operation.finish({status: "cancelled"}));
      await operation.panel.start({...request, focusPanel: true});
    } else port.postMessage(request);
  })().catch(() => operation ? operation.finish({status: "cancelled"}) : reply({status: "cancelled"}));
  return true;
});

// Conditional offers use the same native panel. Native selection is the trusted
// interaction; the original conditional browser request keeps its existing owner.
const passkeyOffers = new Map();
function closePasskeyOffer(token, dismiss = true, status = "cancelled") {
  const offer = passkeyOffers.get(token);
  if (!offer) return;
  passkeyOffers.delete(token); clearTimeout(offer.timeout);
  offer.panel?.stop(); offer.native?.disconnect(); offer.answer({status});
  if (dismiss) chrome.tabs.sendMessage?.(offer.tabId, {action: "passkey-offer-dismiss", requestID: offer.requestID, status},
    {documentId: offer.documentId}).catch(() => {});
}
function closeTabOffers(tabId) { for (const [token, offer] of passkeyOffers) if (offer.tabId === tabId) closePasskeyOffer(token); }
chrome.tabs.onUpdated?.addListener((tabId, change) => { if (change.status === "loading" || change.url) closeTabOffers(tabId); });
chrome.tabs.onRemoved.addListener(closeTabOffers);
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (!["passkey-offer", "close-passkey-offer"].includes(message?.action)) return;
  const tabId = sender.tab?.id;
  if (sender.frameId !== 0 || !tabId || !sender.documentId || !sender.url) return;
  if (message.action === "close-passkey-offer") {
    const closing = [...passkeyOffers.values()].find(o => o.tabId === tabId &&
      o.documentId === sender.documentId && sender.origin === o.origin &&
      (o.token === message.token || o.requestID === message.requestID));
    if (closing) {
      closing.closing = true;
      closePasskeyOffer(closing.token, false);
    }
    reply({});
    return true;
  }
  if (typeof message.options !== "string" || message.options.length > 12000 ||
      !/^[a-f0-9-]{36}$/.test(message.requestID ?? "")) { reply({}); return true; }
  const token = crypto.randomUUID();
  let answered = false;
  const offer = {tabId, documentId: sender.documentId, origin: sender.origin,
    token, requestID: message.requestID, options: message.options, explicit: message.explicit === true,
    answer(value) { if (!answered) { answered = true; reply(value); } },
    timeout: setTimeout(() => closePasskeyOffer(token), 115000)};
  // Publish only the cancellation handle until the sender is verified.
  passkeyOffers.set(token, offer);
  (async () => {
    const source = await trustedContent(sender);
    if (passkeyOffers.get(token) !== offer) return;
    if (!source || browserOperations.has(tabId) || (!offer.explicit &&
        (interactiveInline(tabId) || [...passkeyOffers.values()].some(o => o.tabId === tabId && o.explicit)))) {
      return closePasskeyOffer(token, false);
    }
    for (const [otherToken, other] of passkeyOffers) {
      if (other !== offer && other.tabId === tabId && other.native) closePasskeyOffer(otherToken);
    }
    Object.assign(offer, source);
    startPasskeyOffer(offer);
  })().catch(() => closePasskeyOffer(token, false));
  return true;
});
function startPasskeyOffer(offer) {
  if (offer.closing || passkeyOffers.get(offer.token) !== offer) return;
  const id = offer.id = crypto.randomUUID(), port = chrome.runtime.connectNative(host);
  offer.native = port;
  const current = () => !offer.closing && passkeyOffers.get(offer.token) === offer && offer.native === port;
  offer.panel = watchPasskeyPanel(offer, port, id, current, () => closePasskeyOffer(offer.token));
  port.onDisconnect.addListener(() => {
    if (offer.native !== port || offer.responding) return;
    const error = chrome.runtime.lastError;
    if (error) log.record("passkey-offer", nativeConnectionError(error));
    closePasskeyOffer(offer.token, true, "cancelled");
  });
  let responseRevision = 0;
  port.onMessage.addListener(response => {
    const revision = ++responseRevision;
    (async () => {
      if (!current()) return;
      if (response.id !== id) return closePasskeyOffer(offer.token);
      if (response.status === "confirm") return offer.panel.confirm(response);
      if (response.status === "ok" && typeof response.passkey === "string") {
        offer.responding = true;
        await liveDocument(offer);
        if (!current() || revision !== responseRevision) return;
        await tabMessage(offer.tabId, {action: "passkey-offer-result", requestID: offer.requestID, passkey: response.passkey},
          {documentId: offer.documentId});
        return closePasskeyOffer(offer.token, false);
      }
      closePasskeyOffer(offer.token, true, response.status === "fallback" ? "fallback" : "cancelled");
    })().catch(() => closePasskeyOffer(offer.token));
  });
  // Conditional offers can arm Touch ID while Chrome keeps keyboard focus.
  offer.panel.start({version: 1, id, url: offer.url, mode: "passkey-get",
    choose: true, allowUnlock: true, focusPanel: offer.explicit, passkeyOptions: offer.options});
  offer.answer({token: offer.token});
}
