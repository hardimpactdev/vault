#!/usr/bin/env node
// Real-Chrome proof for security-review/70 (public fixtures only, no Vault app needed).
// Loads an unpacked copy of the extension in a temporary profile, types and submits with
// trusted input events and reads what the worker stored for the tab.
//
//   CHROME=<binary> node Scripts/chrome-step1-proof.mjs [ChromeExtension dir]
//   node Scripts/chrome-step1-proof.mjs --cases    (the capture cases as JSON, for another engine)
//
// Page.reload and history navigation over DevTools start in the browser, like its own buttons.
import {spawn, execFileSync} from "node:child_process"; import crypto from "node:crypto";
import fs from "node:fs"; import http from "node:http"; import https from "node:https"; import os from "node:os"; import path from "node:path";

const user = `<input name="email" autocomplete="username">`, next = `<button>Next</button>`, script = `<button type="button">Next</button>`;
const form = (attributes, inner = user + next) => `<form ${attributes}>${inner}</form>`, post = `method="post" action="/session"`;
const consume = `i.addEventListener("keydown", e => { if (e.key === "Enter") e.preventDefault(); });`;
const enter = then => `i.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); setTimeout(() => { ${then} }, 300); } });`;
const handled = then => `f.addEventListener("submit", e => { e.preventDefault(); setTimeout(() => { ${then} }, 300); });`;
const spinner = `addEventListener("beforeunload", () => { i.style.display = "none"; });`;
const late = method => `addEventListener("submit", e => { e.target.method = "${method}"; });`, again = `b.addEventListener("click", () => f.requestSubmit());`;
const shadow = (attributes, inner) => `<x-login><template shadowrootmode="open">${form(attributes, inner)}</template></x-login>`;
// Shows and focuses a password field while the username stays in the form, hidden.
const cover = `i.style.display = "none"; i.insertAdjacentHTML("afterend", '<input type="password">'); i.nextElementSibling.focus();`;
const scripted = then => `f.addEventListener("submit", e => { e.preventDefault(); ${then} });`, onload = `document.querySelector("iframe").onload = () => { ${cover} };`;
const beyond = then => `${then} side.contentDocument.body.innerHTML = '<input type="password" autocomplete="current-password" style="width:150px;height:30px">'; side.contentDocument.querySelector("input").focus();`;
const framed = (attributes, address = "") => `<iframe width="500" height="200" ${address} data-form='${form(attributes)}'></iframe>`, page = `src="/frame"`;
const sink = (address = "") => `<iframe name="sink" ${address} hidden></iframe>`, side = `<iframe name="side" src="/frame" width="200" height="60"></iframe>`;
// A router that turns the page's own links to /password into a route of the same document.
const route = then => `navigation.addEventListener("navigate", e => { if (e.destination.url.endsWith("/password")) e.intercept({handler: async () => { ${then} }}); });`;
// Runs when the user presses the key of `then: "key"`.
const keyed = then => `document.addEventListener("keydown", e => { if (e.key === "z") setTimeout(() => { ${then} }, 100); });`;
// Below the username's picker, which would take the press.
const card = `<input name="cardnumber" autocomplete="cc-number" style="display:block;width:300px;margin-top:300px">`;
const agree = `<label><input type="checkbox" name="agree" required>I agree</label>`;
// Another visible frame changes its own route again and again, and shows its own password field.
const busy = `setInterval(() => side.contentWindow.history.replaceState({}, "", "/frame?" + Date.now()), 150); side.contentDocument.body.innerHTML = '<input type="hidden">';`;
const react = `action="javascript:throw new Error('React form unexpectedly submitted.')"`;
const beside = (extra, inner = user) => form(post, inner + extra + next);
// [name, html, page script, key or press, what the user does next, recorded]. `step2()` swaps
// the username for a password field. i, f and b are the username field, form and button.
export const cases = [
  // F1: only the page's own submission or navigation counts.
  ["no-op Enter, Reload", user + script, "", "enter", "reload", false],
  ["no-op Enter, Reload, page hides its form when it unloads", user + script, spinner, "enter", "reload", false],
  ["consumed Enter, Reload", form(post), consume, "enter", "reload", false],
  ["consumed Enter, Back, page hides its form when it unloads", form(post), consume + spinner, "enter", "back", false],
  ["consumed Enter, address bar", form(post), consume, "enter", "load", false],
  ["no-op Enter, Back within the page", user + script, `history.pushState({}, "", "?b"); addEventListener("popstate", () => step2());`, "enter", "back", false],
  ["no-op press, Reload", user + script, "", "click", "reload", false],
  ["cancelled default click, Reload", form(post), `b.addEventListener("click", e => e.preventDefault());`, "enter", "reload", false],
  ["cancelled submit, Reload", form(post), handled(""), "enter", "reload", false],
  ["consumed Enter, script navigates", form(post), enter(`location.href = "/password";`), "enter", "", true],
  ["consumed Enter, script navigates, page hides its form when it unloads", form(post), spinner + enter(`location.href = "/password";`), "enter", "", true],
  ["consumed Enter, script reloads", form(post), enter("location.reload();"), "enter", "", true],
  ["press, script navigates at once", user + script, `b.addEventListener("click", () => { location.href = "/password"; });`, "click", "", true],
  ["consumed Enter, script navigates at once, page hides its form when it unloads", form(post), spinner + `i.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); location.href = "/password"; } });`, "enter", "", true],
  ["handled submit, script navigates at once", form(""), `f.addEventListener("submit", e => { e.preventDefault(); location.href = "/password"; });`, "enter", "", true],
  ["press, router announces the route itself", user + script, `b.addEventListener("click", () => { history.pushState({}, "", "/password"); step2(); dispatchEvent(new PopStateEvent("popstate")); });`, "click", "", true],
  ["handled submit, new route", form(post), handled(`history.pushState({}, "", "/password"); step2();`), "enter", "", true],
  ["press, hash route", user + script, `b.addEventListener("click", () => setTimeout(() => { location.hash = "#/password"; step2(); }, 300));`, "click", "", true],
  // F2: an effective GET is not recorded.
  ["native POST", form(post), "", "enter", "", true],
  ["native, no method", form(`action="/session"`), "", "enter", "", false],
  ["native, invalid method", form(`method="put" action="/session"`), "", "click", "", false],
  ["native, no method, page hides its form when it unloads", form(`action="/session"`), spinner, "click", "", false],
  ["POST changed to GET late", form(post), `f.addEventListener("submit", () => { f.method = "get"; });`, "enter", "", false],
  ["no method changed to POST late", form(`action="/session"`), `f.addEventListener("submit", () => { f.method = "post"; });`, "enter", "", true],
  // The last handler has the final word about the method, also one on the window.
  ["no method changed to POST by a window handler", form(`action="/session"`), late("post"), "enter", "", true],
  ["no method changed to POST by a window handler, press", form(`action="/session"`), late("post"), "click", "", true],
  ["no method changed to POST by a window handler, into a blank frame", sink() + form(`action="/session" target="sink"`), late("post"), "enter", "", true],
  ["no method changed to POST by a window handler, into a hidden page", sink(page) + form(`action="/session" target="sink"`), late("post"), "enter", "", true],
  ["POST changed to GET by a window handler", form(post), late("get"), "enter", "", false],
  ["POST changed to GET by a window handler, into a blank frame", sink() + form(`${post} target="sink"`), late("get"), "enter", "", false],
  ["GET by a window handler, restored in a microtask", form(post, user + script), again + `addEventListener("submit", () => { f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  ["GET that stops on its way into a blank frame, restored in a microtask", sink() + form(`${post} target="sink"`, user + script), again + `f.addEventListener("submit", e => { e.stopPropagation(); f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  ["POST, hidden while busy, then changed to GET and sent", form(post), `f.addEventListener("submit", e => { e.preventDefault(); f.style.display = "none"; setTimeout(() => { f.method = "get"; f.submit(); }, 700); });`, "enter", "", false],
  ["POST, hidden while busy, then sent", form(post), `f.addEventListener("submit", e => { e.preventDefault(); f.style.display = "none"; setTimeout(() => f.submit(), 700); });`, "enter", "", true],
  ["POST sent by a script into a blank frame, step 2 when it has loaded", sink() + form(`${post} target="sink"`), `f.addEventListener("submit", e => { e.preventDefault(); document.querySelector("iframe").onload = step2; f.submit(); });`, "enter", "", true],
  ["the same by GET, method restored at once", sink() + form(`${post} target="sink"`), `f.addEventListener("submit", e => { e.preventDefault(); document.querySelector("iframe").onload = step2; f.method = "get"; f.submit(); f.method = "post"; });`, "enter", "", false],
  ["the same by GET, step 2 shown at once", sink() + form(`${post} target="sink"`), `f.addEventListener("submit", e => { e.preventDefault(); f.method = "get"; f.submit(); f.method = "post"; ${cover} });`, "enter", "", false],
  ["no method, handled", form(`action="/session"`), handled("step2();"), "enter", "", true],
  ["no method, same address, script navigates", form(""), handled(`location.href = location.pathname + "?step=2";`), "enter", "", true],
  ["form.submit() by GET", form(`action="/session"`, user + script), `b.addEventListener("click", () => f.submit());`, "click", "", false],
  ["form.submit() by GET, field without a name", form(`action="/session"`, `<input autocomplete="username"><input type="hidden" name="next" value="1">` + script), `b.addEventListener("click", () => f.submit());`, "click", "", false],
  ["no method, the submit handler shows step 2 but does not cancel", form(`action="/session"`), `f.addEventListener("submit", () => { ${cover} });`, "enter", "", false],
  ["no method, the click handler shows step 2 but does not cancel", form(`action="/session"`), `b.addEventListener("click", () => { ${cover} });`, "click", "", false],
  ["no method, the key handler shows step 2 but does not cancel", form(`action="/session"`), `i.addEventListener("keydown", e => { if (e.key === "Enter") { ${cover} } });`, "enter", "", false],
  ["POST changed to GET after the handler showed step 2", form(post), `f.addEventListener("submit", () => { ${cover} f.method = "get"; });`, "enter", "", false],
  ["no method, the submit handler shows step 2 and cancels last", form(`action="/session"`), `f.addEventListener("submit", e => { ${cover} e.preventDefault(); });`, "enter", "", true],
  ["the name is copied and sent by form.submit() by GET", form(`action="/session"`, user + `<input type="hidden" name="login">` + next), `f.addEventListener("submit", e => { e.preventDefault(); f.login.value = i.value; i.disabled = true; f.submit(); });`, "enter", "", false],
  ["GET only while form.submit() runs", form(post, user + script), `b.addEventListener("click", () => { f.method = "get"; f.submit(); f.method = "post"; });`, "click", "", false],
  ["POST to an address with a query of a control's name", form(`method="post" action="/session?next=1"`, user + `<input type="hidden" name="next" value="1">` + next), "", "enter", "", true],
  ["a form that is removed at once sends the name by GET", form(post, user + script), `b.addEventListener("click", () => { const g = document.createElement("form"); g.action = "/other"; g.innerHTML = '<input type="hidden" name="q">'; g.q.value = i.value; document.body.append(g); g.submit(); g.remove(); });`, "click", "", false],
  ["GET, method restored in a microtask", form(post, user + script), `b.addEventListener("click", () => f.requestSubmit()); f.addEventListener("submit", () => { f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  ["script navigates with the name in the query", form(""), handled(`location.href = "/password?login_hint=" + encodeURIComponent(i.value);`), "enter", "", false],
  ["new route with the name in the query", form(""), handled(`history.pushState({}, "", "/password?login_hint=" + encodeURIComponent(i.value)); step2();`), "enter", "", true],
  ["React action, no method, not handled", form(react), "", "enter", "", false],
  ["React action, no method, handled", form(react), handled("step2();"), "enter", "", true],
  ["method dialog, nothing sent", form(`method="dialog"`), "", "enter", "", false],
  ["no method, step 2 shown, the page stops the submit event before Vault sees it", form(`action="/session"`), `addEventListener("submit", e => e.stopImmediatePropagation(), true); b.addEventListener("click", () => { ${cover} });`, "click", "", false],
  ["form in a frame, POST", framed(`method="post" action="/session"`), "", "enter", "", true],
  ["POST to an address with the typed name in its query", form(post), `f.addEventListener("submit", () => { f.action = "/session?login_hint=" + encodeURIComponent(i.value); });`, "enter", "", true],
  ["no method, sent by form.submit() into a blank hidden frame, step 2", sink() + form(`action="/session" target="sink"`), handled("f.submit(); setTimeout(step2, 200);"), "enter", "", false],
  ["no method, sent by form.submit() into a hidden page, step 2", sink(page) + form(`action="/session" target="sink"`), handled("f.submit(); setTimeout(step2, 200);"), "enter", "", false],
  ["no method, sent at once by form.submit() into a hidden page, step 2", sink(page) + form(`action="/session"`), `f.addEventListener("submit", e => { e.preventDefault(); f.target = "sink"; f.submit(); f.target = ""; step2(); });`, "enter", "", false],
  ["no method, sent at once by form.submit(), step 2", form(`action="/session"`), `f.addEventListener("submit", e => { e.preventDefault(); f.submit(); ${cover} });`, "enter", "", false],
  ["GET only while form.submit() runs, step 2", form(post, user + script), `b.addEventListener("click", () => { f.method = "get"; f.submit(); f.method = "post"; ${cover} });`, "click", "", false],
  ["no method, hidden while busy, then sent by form.submit()", form(`action="/session"`), `f.addEventListener("submit", e => { e.preventDefault(); f.style.display = "none"; setTimeout(() => f.submit(), 700); });`, "enter", "", false],
  ["no method, removed, step 2 later", form(`action="/session"`), `f.addEventListener("submit", e => { e.preventDefault(); f.remove(); setTimeout(() => document.body.insertAdjacentHTML("beforeend", '<input type="password">'), 700); });`, "enter", "", true],
  ["no method, sent by form.submit() into a blank frame, then the next page", sink() + form(`action="/session" target="sink"`), handled(`f.submit(); setTimeout(() => { location.href = "/password"; }, 100);`), "enter", "", false],
  ["POST into a blank frame, changed to GET in between", sink() + form(`${post} target="sink"`, user + script), `b.addEventListener("click", () => f.requestSubmit()); f.addEventListener("submit", () => { f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  ["POST sent by form.submit() into a hidden page", sink(page) + form(`${post} target="sink"`), handled("f.submit();"), "enter", "", true],
  ["POST into a hidden page", sink(page) + form(`${post} target="sink"`), "", "click", "", true],
  ["POST into a hidden page, changed to GET in between", sink(page) + form(`${post} target="sink"`, user + script), `b.addEventListener("click", () => f.requestSubmit()); f.addEventListener("submit", () => { f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  // F8: a press that the browser does not turn into a submission is none.
  ["required box unchecked, POST into another frame, press", sink() + form(`${post} target="sink"`, user + agree + next), "", "click", "", false],
  ["required box unchecked, POST into another frame, Enter", sink() + form(`${post} target="sink"`, user + agree + next), "", "enter", "", false],
  ["required box unchecked, POST into a hidden page, press", sink(page) + form(`${post} target="sink"`, user + agree + next), "", "click", "", false],
  ["required box unchecked, POST into another window, Enter", form(`${post} target="_blank"`, user + agree + next), "", "enter", "", false],
  ["required box checked, POST into another frame, press", sink() + form(`${post} target="sink"`, user + agree.replace("required", "required checked") + next), "", "click", "", true],
  ["required box unchecked, not validated, POST into another frame", sink() + form(`${post} target="sink" novalidate`, user + agree + next), "", "enter", "", true],
  ["Next disables itself and shows step 2, no method, press", form(`action="/session"`), `b.addEventListener("click", () => { b.disabled = true; step2(); });`, "click", "", true],
  ["Next disables itself and shows step 2, no method, Enter", form(`action="/session"`), `b.addEventListener("click", () => { b.disabled = true; ${cover} });`, "enter", "", true],
  ["Next shows a required password that blocks its submission, no method", form(`action="/session"`), `b.addEventListener("click", () => { ${cover} i.nextElementSibling.required = true; });`, "click", "", true],
  // F9: another frame's routes say nothing about this login.
  ["consumed Enter, another frame changes its route", side + form(post), consume + busy, "enter", "", false],
  ["no-op Enter, another frame changes its route", side + user + script, busy, "enter", "", false],
  ["no-op press, another frame changes its route", side + user + script, busy, "click", "", false],
  ["consumed Enter, another frame goes to another page", side + form(post), enter(`side.src = "/other";`), "enter", "", false],
  ["consumed Enter, another frame shows a password", side + form(post), enter(`side.contentDocument.body.innerHTML = '<input type="password">';`), "enter", "", false],
  ["handled submit beside a busy frame, step 2", side + form(post), busy + handled("step2();"), "enter", "", true],
  ["form in a frame with an address, POST", framed(post, page), "", "enter", "", true],
  ["form in a frame with an address, no method", framed(`action="/session"`, page), "", "enter", "", false],
  ["form in a frame with an address, new route", framed(post, page), handled(`frame.contentWindow.history.pushState({}, "", "/password"); step2();`), "enter", "", true],
  ["form in a frame with an address, step 2", framed(post, page), handled("step2();"), "enter", "", true],
  ["form in a frame with an address, the page around it moves on", framed(post, page), handled(`location.href = "/password";`), "enter", "", true],
  ["consumed Enter in a frame, the page around it changes its route", framed(post, page), enter(`history.replaceState({}, "", "?other");`), "enter", "", false],
  ["POST into a hidden frame, step 2", `<iframe name="sink" hidden></iframe>` + form(`${post} target="sink"`), `f.addEventListener("submit", () => setTimeout(step2, 300));`, "enter", "", true],
  ["no method, into a hidden frame, step 2", `<iframe name="sink" hidden></iframe>` + form(`action="/session" target="sink"`), `f.addEventListener("submit", () => setTimeout(step2, 300));`, "enter", "", false],
  ["form in a frame, no method", framed(`action="/session"`), "", "enter", "", false],
  ["another form sends the name by GET", form(post, user + script), `b.addEventListener("click", () => { const g = document.createElement("form"); g.action = "/other"; g.innerHTML = '<input type="hidden" name="q">'; g.q.value = i.value; document.body.append(g); g.submit(); });`, "click", "", false],
  ["no method, the page stops the submit event before Vault sees it", form(`action="/session"`), `addEventListener("submit", e => e.stopImmediatePropagation(), true);`, "enter", "", false],
  ["POST, the page stops the submit event before Vault sees it", form(post), `addEventListener("submit", e => e.stopImmediatePropagation(), true);`, "enter", "", true],
  ["form.submit() by POST", form(post, user + script), `b.addEventListener("click", () => f.submit());`, "click", "", true],
  // F6: a secret field on screen means this is not step 1.
  ["disabled password", beside(`<input type="password" disabled>`), handled(`document.querySelector("[type=password]").disabled = false;`), "enter", "", false],
  ["disabled password, press", beside(`<input type="password" disabled>`), "", "click", "", false],
  ["read-only code", beside(`<input name="code" autocomplete="one-time-code" readonly>`), "", "enter", "", false],
  ["disabled split code", beside(`<div>${`<input inputmode="numeric" maxlength="1" style="width:30px" disabled>`.repeat(6)}</div>`), "", "enter", "", false],
  ["password in a disabled fieldset", beside(`<fieldset disabled><input type="password"></fieldset>`), "", "enter", "", false],
  ["aria-hidden password on screen", beside(`<input type="password" aria-hidden="true" tabindex="-1" disabled>`), "", "enter", "", false],
  ["hidden password", beside(`<input type="password" style="display:none">`), "", "enter", "", true],
  ["1px password", beside(`<input type="password" tabindex="-1" style="position:absolute;width:1px;height:1px;padding:0;border:0">`), "", "enter", "", true],
  ["password outside the page", beside(`<input type="password" tabindex="-1" style="position:absolute;left:-9999px">`), "", "enter", "", true],
  ["password in a collapsed section, which opens", beside(`<div style="height:0;overflow:hidden"><input type="password" disabled></div>`), handled(`document.querySelector("div").style.height = "auto";`), "enter", "", true],
  // F12: the first list of step 2 has to know the account. /redirect answers with 303 to /done.
  ["POST into a blank frame, redirected, password when it has loaded", sink() + form(`method="post" action="/redirect" target="sink"`), onload, "enter", "", true],
  ["redirected, no method", sink() + form(`action="/redirect" target="sink"`), onload, "enter", "", false],
  ["redirected, no method, sent by a script", sink() + form(`action="/redirect" target="sink"`), onload + scripted("f.submit();"), "enter", "", false],
  ["redirected, POST sent by a script", sink() + form(`method="post" action="/redirect" target="sink"`), onload + scripted("f.submit();"), "enter", "", true],
  ["redirected, GET with the method restored at once", sink() + form(`method="post" action="/redirect" target="sink"`), onload + scripted(`f.method = "get"; f.submit(); f.method = "post";`), "enter", "", false],
  ["redirected, no method, back to the action without its query", sink() + form(`action="/strip" target="sink"`), onload + scripted("f.submit();"), "enter", "", false],
  ["POST by a script into a blank frame, password at once", sink() + form(`method="post" action="/redirect" target="sink"`), scripted(`f.submit(); ${cover}`), "enter", "", true],
  ["handled POST, username gone, password in another frame", side + form(post), scripted(beyond("i.remove();")), "enter", "", true],
  ["handled POST, username gone later, password in another frame", side + form(post), handled(beyond("f.remove();")), "enter", "", true],
  ["handled without a method, username gone, password in another frame", side + form(""), handled(beyond("f.remove();")), "enter", "", true],
  ["handled POST, username stays, password in another frame", side + form(post), handled(beyond("")), "enter", "", false],
  ["handled POST, password in a section that is still opening", form(post), handled(`i.remove(); f.insertAdjacentHTML("beforeend", '<div style="height:0;overflow:hidden;transition:height 1s"><input type="password" autocomplete="current-password"></div>'); f.querySelector("div input").focus(); f.querySelector("div").style.height = "40px";`), "enter", "", true],
  // Sent by GET into a blank frame, a POST only once that has loaded: no address proves it. `prior`:
  // an earlier step 1 of this tab stays, also when the user goes on and leaves the page.
  ["redirected, no method, a POST only after it was sent", sink() + form(`action="/redirect" target="sink"`), `document.querySelector("iframe").onload = () => { f.method = "post"; ${cover} };` + scripted("f.submit();"), "enter", "key", false, "prior"],
  ["redirected, no method, a POST only after it was sent, press", sink() + form(`action="/redirect" target="sink"`), `document.querySelector("iframe").onload = () => { f.method = "post"; ${cover} };` + scripted("f.submit();"), "click", "key", false, "prior"],
  ["no method, a POST before a script sends it", form(`action="/session"`), scripted(`f.method = "post"; f.submit();`), "enter", "", true, "prior"],
  // F2: a new route, or a username that is gone, proves nothing. The form can still go by GET.
  ["consumed Enter, the page only changes its route", form(post), enter(`history.pushState({}, "", "?other");`), "enter", "", false],
  ["no method, new route, then sent by form.submit()", form(`action="/session"`), scripted(`history.replaceState({}, "", "/busy"); f.submit();`), "enter", "", false],
  ["no method, new route, sent later by form.submit()", form(`action="/session"`), scripted(`history.pushState({}, "", "/busy"); setTimeout(() => f.submit(), 700);`), "click", "", false],
  ["no method, new route and hidden, sent later by form.submit()", form(`action="/session"`), scripted(`history.pushState({}, "", "/busy"); f.style.display = "none"; setTimeout(() => f.submit(), 700);`), "enter", "", false],
  ["no method, new route, step 2 later", form(`action="/session"`), scripted(`history.pushState({}, "", "/busy"); setTimeout(step2, 700);`), "enter", "", true],
  ["no method, hidden while busy, sent by GET after the user presses a key", form(`action="/session"`), scripted(`i.blur(); f.style.display = "none";`) + keyed("f.submit();"), "enter", "key", false],
  ["POST, hidden while busy, changed to GET and sent after the user presses a key", form(post), scripted(`i.blur(); f.style.display = "none";`) + keyed(`f.method = "get"; f.submit();`), "click", "key", false],
  ["no method, hidden while busy, step 2 after the user presses a key", form(`action="/session"`), scripted(`i.blur(); f.style.display = "none";`) + keyed(`f.style.display = ""; step2();`), "enter", "key", true],
  ["no method, hidden while busy, sent by GET after more than 10 seconds", form(`action="/session"`), scripted(`f.style.display = "none"; setTimeout(() => f.submit(), 10700);`), "enter", "wait", false],
  ["no method, hidden while busy, step 2 after more than 10 seconds", form(`action="/session"`), scripted(`f.style.display = "none"; setTimeout(() => { f.style.display = ""; step2(); }, 10700);`), "enter", "wait", true],
  // A next page that a script opens counts once it is there: a GET can still take its place. Of
  // several navigations at once, the GET decides. (WebKit sends none into a frame in that moment.)
  ["no method, the next page at once, then sent by form.submit()", form(`action="/session"`), scripted(`location.href = "/slow"; f.submit();`), "enter", "", false],
  ["no method, the next page at once, then sent by form.submit() a task later", form(`action="/session"`), scripted(`location.href = "/slow"; setTimeout(() => f.submit(), 0);`), "click", "", false],
  ["no method, a slow next page, then sent by form.submit()", form(`action="/session"`), scripted(`location.href = "/slow"; setTimeout(() => f.submit(), 300);`), "enter", "", false],
  ["no method, a slow next page, then sent into a hidden page", sink(page) + form(`action="/session" target="sink"`), scripted(`location.href = "/slow"; setTimeout(() => f.submit(), 300);`), "enter", "", false],
  ["no method, a slow next page", form(`action="/session"`), scripted(`location.href = "/slow";`), "enter", "", true],
  ["no method, a script opens step 2", form(`action="/session"`), scripted(`location.href = "/step2/" + i.value;`), "enter", "", true],
  ["no method, a slow next page, the user presses a key", form(`action="/session"`), scripted(`location.href = "/slow";`), "enter", "keynow", true],
  ["no method, a next page without content, step 2", form(`action="/session"`), scripted(`location.href = "/none"; setTimeout(step2, 500);`), "enter", "", true],
  ["no method, the page makes a new route of the next page, step 2", form(`action="/session"`), route("step2();") + scripted(`location.href = "/password";`), "enter", "", true],
  ["no method, the page makes a new route of the next page, sent later by form.submit()", form(`action="/session"`), route(`f.style.display = "none";`) + scripted(`location.href = "/password"; setTimeout(() => f.submit(), 500);`), "enter", "", false],
  ["no method, the page only makes a new route of the next page, Reload", form(`action="/session"`), route("") + scripted(`location.href = "/password";`), "enter", "reload", false],
  ["form in a frame with an address, a script opens its next page", framed(post, page), handled(`frame.contentWindow.location.href = "/password";`), "enter", "", true],
  ["form in a frame with an address, the page around it swaps it for step 2", framed(post, page), handled(`frame.insertAdjacentHTML("afterend", '<input type="password">'); frame.remove();`), "enter", "", true],
  ["form in a frame with an address, the frame is removed, Reload", framed(post, page), handled(`frame.remove();`), "enter", "reload", false],
  ["no method, sent into a hidden page, and the next page at once", sink(page) + form(`action="/session" target="sink"`), scripted(`f.submit(); location.href = "/slow";`), "enter", "", false],
  ["no method, the next page at once, and sent into a hidden page", sink(page) + form(`action="/session" target="sink"`), scripted(`location.href = "/slow"; f.submit();`), "enter", "", false],
  ["POST sent into a hidden page, and the next page at once", sink(page) + form(`${post} target="sink"`), scripted(`f.submit(); location.href = "/slow";`), "enter", "", true],
  // Aimed at a blank frame for a moment.
  ["no method, sent into a blank frame, target restored, then the next page", sink() + form(`action="/session"`), scripted(`f.target = "sink"; f.submit(); f.target = ""; setTimeout(() => { location.href = "/password"; }, 200);`), "enter", "", false],
  ["no method, sent into a blank frame, target restored, step 2", sink() + form(`action="/session"`), scripted(`f.target = "sink"; f.submit(); f.removeAttribute("target"); ${cover}`), "click", "", false],
  ["POST sent into a blank frame, target restored, step 2", sink() + form(post), scripted(`f.target = "sink"; f.submit(); f.removeAttribute("target"); ${cover}`), "enter", "", true],
  ["no method, sent into a blank frame, though the button has another target, step 2", sink() + form(`action="/session" target="sink"`, user + `<button formtarget="_self">Next</button>`), scripted(`f.submit(); ${cover}`), "enter", "", false],
  // The action already has the query that the GET makes.
  ["GET to an action with the same query, method restored in a microtask", form(post, user + script), again + `f.addEventListener("submit", () => { f.action = "/session?email=" + encodeURIComponent(i.value); f.method = "get"; queueMicrotask(() => { f.method = "post"; }); });`, "click", "", false],
  ["GET to an action with the same query, only while form.submit() runs", form(post), scripted(`f.action = "/session?email=" + encodeURIComponent(i.value); f.method = "get"; f.submit(); f.method = "post";`), "enter", "", false],
  // F13: a card field on a checkout is no step 2.
  ["checkout, prevented Enter, press on the card number", form(post, user + card + next), consume, "enter", "card", false, "prior"],
  ["checkout, no-op press, press on the card number", user + card + script, "", "click", "card", false, "prior"],
  ["checkout, cancelled submit, press on the card number", form(post, user + card + next), handled(""), "enter", "card", false, "prior"],
  // F7: a form in an open shadow root. Its submit event loses its target after dispatch.
  ["shadow root, native POST", shadow(post), "", "enter", "", true],
  ["shadow root, native POST, press, page hides its form when it unloads", shadow(post), spinner, "click", "", true],
  ["shadow root, POST changed to GET late", shadow(post), `f.addEventListener("submit", () => { f.method = "get"; });`, "enter", "", false],
  ["shadow root, no method", shadow(`action="/session"`), "", "click", "", false],
  ["shadow root, cancelled submit, Reload", shadow(post), handled(""), "enter", "reload", false],
  ["shadow root, handled submit, step 2", shadow(post), handled("step2();"), "enter", "", true],
].map(([name, html, js, act, then, recorded, prior]) => ({name, act, then, recorded, prior: Boolean(prior), lists: /password (when|at once|in another frame|in a section that is still)|^redirected/.test(name) && !name.startsWith("consumed"), page: `<!doctype html><title>login</title><style>input,button{height:30px}</style>${html}<script>
let i, f, b;
const step2 = () => { i.insertAdjacentHTML("afterend", '<input type="password" autocomplete="current-password">'); i.remove(); };
// A frame with an address has to load before it can hold the form; a blank one is ready at once.
const frame = document.querySelector("iframe[data-form]"), side = document.querySelector("iframe[name=side]");
window.ready = Promise.all([...document.querySelectorAll("iframe[src]")].map(one => new Promise(resolve => { one.onload = resolve; }))).then(() => {
  if (frame) frame.contentDocument.body.innerHTML = frame.dataset.form;
  const root = document.querySelector("x-login")?.shadowRoot ?? frame?.contentDocument ?? document;
  i = root.querySelector("[autocomplete=username]"); f = root.querySelector("form"); b = root.querySelector("button");
  window.pressed = false; b.addEventListener("click", () => { window.pressed = true; }, true);
  ${js}
});</script>`}));
if (process.argv[2] === "--cases") { await new Promise(resolve => process.stdout.write(JSON.stringify(cases), resolve)); process.exit(0); }

const source = path.resolve(process.argv[2] ?? path.join(import.meta.dirname, "../ChromeExtension"));
const work = fs.mkdtempSync(path.join(os.tmpdir(), "vault-step1-proof-")), extension = path.join(work, "extension");
fs.cpSync(source, extension, {recursive: true});
const manifest = JSON.parse(fs.readFileSync(path.join(extension, "manifest.json"), "utf8"));
manifest.host_permissions = ["https://*/*"]; // Granted at install instead of through the setup page.
fs.writeFileSync(path.join(extension, "manifest.json"), JSON.stringify(manifest));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=a.example", "-days", "1", "-keyout", `${work}/key.pem`, "-out", `${work}/cert.pem`], {stdio: "ignore"});
const gets = []; // The queries that the browser really sent.
const serve = (req, res) => {
  req.resume(); if (req.method === "GET") gets.push(decodeURIComponent(new URL(req.url, "https://a.example").search)); const [, kind, index] = new URL(req.url, "https://a.example").pathname.split("/");
  if (kind === "redirect" || (kind === "strip" && req.url.includes("?"))) { res.writeHead(303, {location: kind === "strip" ? "/strip" : "/done"}); return res.end(); }
  if (kind === "none") { res.writeHead(204); return res.end(); }
  if (kind === "slow") { setTimeout(() => { res.writeHead(200, {"content-type": "text/html"}); res.end("<!doctype html><title>slow</title>"); }, 1000); return; }
  res.writeHead(200, {"content-type": "text/html; charset=utf-8"});
  res.end(kind === "login" ? cases[index].page : kind === "step2" ? `<!doctype html><title>step 2</title><form method="post">${'<input type="password" autocomplete="current-password" autofocus style="width:300px;height:30px">'}</form>` :
    "<!doctype html><title>other</title><p>Public page");
};
const secure = https.createServer({key: fs.readFileSync(`${work}/key.pem`), cert: fs.readFileSync(`${work}/cert.pem`)}, serve), plain = http.createServer(serve);
for (const server of [secure, plain]) await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
// A stand-in for Vault's native host: public logins, narrowed by the request as Vault does it.
const requests = `${work}/requests`, hosts = `${work}/profile/NativeMessagingHosts`, hostScript = `${work}/host.mjs`;
const extensionOrigin = `chrome-extension://${[...crypto.createHash("sha256").update(fs.realpathSync(extension)).digest("hex").slice(0, 32)].map(c => String.fromCharCode(97 + parseInt(c, 16))).join("")}/`;
fs.mkdirSync(hosts, {recursive: true}); fs.writeFileSync(requests, "");
fs.writeFileSync(hostScript, `#!${process.execPath}
import fs from "node:fs"; let data = Buffer.alloc(0);
process.stdin.on("data", chunk => { data = Buffer.concat([data, chunk]);
  while (data.length >= 4 && data.length >= 4 + data.readUInt32LE()) {
    const request = JSON.parse(data.subarray(4, 4 + data.readUInt32LE())); data = data.subarray(4 + data.readUInt32LE());
    fs.appendFileSync(${JSON.stringify(requests)}, JSON.stringify(request) + "\\n");
    const all = ["other@example.com", request.usernameHint ?? "public"], names = request.field === "password" && !request.showAll && request.usernameHint ? [request.usernameHint] : all;
    const reply = Buffer.from(JSON.stringify({id: request.id, status: "suggestions", totalCount: 2, narrowed: names.length < all.length,
      suggestions: names.map((username, index) => ({id: "00000000-0000-0000-0000-00000000000" + index, name: "Public", username, related: false, recent: false}))}));
    const size = Buffer.alloc(4); size.writeUInt32LE(reply.length); process.stdout.write(Buffer.concat([size, reply]));
  } });`, {mode: 0o755});
fs.writeFileSync(`${hosts}/com.nckrtl.vault.json`, JSON.stringify({name: "com.nckrtl.vault", description: "Public fixture", type: "stdio", path: hostScript, allowed_origins: [extensionOrigin]}));
const chrome = spawn(process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new", `--user-data-dir=${work}/profile`,
  "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check", "--window-size=900,700",
  `--host-resolver-rules=MAP *.example:443 127.0.0.1:${secure.address().port}, MAP *.example:80 127.0.0.1:${plain.address().port}`, "about:blank"], {stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"]});
let id = 0, buffer = ""; const waiting = new Map();
chrome.stdio[4].on("data", chunk => {
  buffer += chunk;
  for (let end; (end = buffer.indexOf("\0")) >= 0; buffer = buffer.slice(end + 1)) {
    const message = JSON.parse(buffer.slice(0, end)), call = waiting.get(message.id);
    if (call) { waiting.delete(message.id); message.error ? call.reject(new Error(`${call.method}: ${message.error.message}`)) : call.resolve(message.result); }
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  waiting.set(++id, {resolve, reject, method}); chrome.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + "\0");
});
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const evaluate = async (expression, session) => {
  const {result, exceptionDetails} = await send("Runtime.evaluate", {expression, awaitPromise: true, returnByValue: true}, session);
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
  return result.value;
};
const attach = async targetId => (await send("Target.attachToTarget", {targetId, flatten: true})).sessionId;
const {id: extensionId} = await send("Extensions.loadUnpacked", {path: fs.realpathSync(extension)});
async function worker(expression) {
  for (let attempt = 0; attempt < 40; attempt++, await sleep(100)) {
    const target = (await send("Target.getTargets")).targetInfos.find(t => t.type === "service_worker" && t.url.includes(extensionId));
    if (target) { const session = await attach(target.targetId); try { return await evaluate(expression, session); } finally { send("Target.detachFromTarget", {sessionId: session}).catch(() => {}); } }
  }
  throw new Error("The worker is not running.");
}
const stored = async prefix => Object.fromEntries(Object.entries(await worker("chrome.storage.session.get()")).filter(([key]) => key.startsWith(prefix)));
// Waits for a name that has to arrive. Where none may arrive, the callers wait a fixed time.
async function arrives(text) {
  for (const end = Date.now() + 5000; Date.now() < end; await sleep(100)) {
    const found = Object.entries(await stored("vault-step1-username:")).find(([, value]) => value.username === text);
    if (found) return found[0];
  }
}
// Each page has its own window, so that all of them are visible and focused at once.
async function open(address) {
  const {targetId} = await send("Target.createTarget", {url: "about:blank", newWindow: true}), session = await attach(targetId);
  await send("Page.enable", {}, session); await send("Emulation.setFocusEmulationEnabled", {enabled: true}, session);
  const page = {session, visit: async url => { await send("Page.navigate", {url}, session); await sleep(700); },
    back: async () => { const {currentIndex, entries} = await send("Page.getNavigationHistory", {}, session); await send("Page.navigateToHistoryEntry", {entryId: entries[currentIndex - 1].id}, session); await sleep(700); },
    key: async () => { for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", {type, key: "z", ...(type === "keyDown" ? {text: "z"} : {})}, session); await sleep(300); },
    wait: () => sleep(10000), keynow: () => page.key(),
    card: async () => {
      const [x, y] = await evaluate("(() => { const box = document.querySelector('[autocomplete=cc-number]').getBoundingClientRect(); return [box.x + box.width / 2, box.y + box.height / 2]; })()", session);
      for (const type of ["mousePressed", "mouseReleased"]) await send("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, session);
      await sleep(1200);
    },
    reload: async () => { await send("Page.reload", {}, session); await sleep(700); }, close: () => send("Target.closeTarget", {targetId}),
    async type(text) {
      await evaluate("i.focus()", session);
      for (const key of text) { await send("Input.dispatchKeyEvent", {type: "keyDown", key, text: key}, session); await send("Input.dispatchKeyEvent", {type: "keyUp", key}, session); }
    },
    async submit(act) {
      if (act === "enter") { for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", {type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, ...(type === "keyDown" ? {text: "\r"} : {})}, session); return; }
      const [x, y] = await evaluate("(() => { const box = b.getBoundingClientRect(); return [box.x + box.width / 2, box.y + box.height / 2]; })()", session);
      for (const type of ["mousePressed", "mouseReleased"]) await send("Input.dispatchMouseEvent", {type, x, y, button: "left", clickCount: 1}, session);
    }};
  await page.visit("https://a.example/start"); await page.visit(address); return page;
}
const requestsFor = (mode, url) => fs.readFileSync(requests, "utf8").split("\n").filter(Boolean).map(line => JSON.parse(line)).filter(one => one.mode === mode && one.url === url);
const passwordLists = url => requestsFor("list-login", url).filter(one => one.field === "password");
let failed = 0;
const report = (ok, name, detail = "") => { if (!ok) failed++; console.log(ok ? "PASS" : "FAIL", name, detail); };
try {
  await sleep(1500); // The extension registers its page scripts.
  console.log((await send("Browser.getVersion")).product);
  const capture = async (one, index) => {
    const text = `ann${index}x`, prior = `prior${index}x`, address = `https://a.example/login/${index}`, page = await open(one.prior ? `https://a.example/login/${plainPost}` : address);
    if (one.prior) {
      await evaluate("window.ready.then(() => 0)", page.session); await page.type(prior); await page.submit("enter"); await arrives(prior); await sleep(300); await page.visit(address);
    }
    await evaluate("window.ready.then(() => 0)", page.session);
    await page.type(text);
    const typed = await evaluate("i.value", page.session);
    await page.submit(one.act);
    const slow = one.recorded && ["key", "wait"].includes(one.then); // Not before the user did that.
    // `now`: while the next page still loads.
    if (one.then.endsWith("now")) { await sleep(300); await page[one.then](); }
    if (one.recorded && !slow) await arrives(text); else await sleep(1500);
    const early = slow && Object.values(await stored("vault-step1-username:")).some(value => value.username === text);
    if (one.lists) for (let i = 0; i < 30 && !passwordLists(`https://a.example/login/${index}`).length; i++) await sleep(100);
    if (one.then === "load") await page.visit("https://a.example/password"); else if (one.then && !one.then.endsWith("now")) await page[one.then]();
    if (slow) await arrives(text);
    if (one.then === "card") for (let i = 0; i < 30 && !requestsFor("list-card", address).length; i++) await sleep(100);
    if (one.then === "key") await page.visit("https://a.example/account"); // The page ends without another word.
    const names = Object.values(await stored("vault-step1-username:")).map(value => value.username), found = names.filter(name => name === text).length;
    // Whatever step 2 asked for on this page has to know the recorded account, from its first list on.
    const hints = passwordLists(address).map(list => list.usernameHint), kept = one.recorded ? text : one.prior ? prior : undefined;
    const suggested = one.then !== "card" || requestsFor("list-card", address).length > 0, stays = !one.prior || names.includes(prior) === !one.recorded;
    report(typed === text && found === Number(one.recorded) && hints.every(hint => hint === kept) && (!one.lists || hints.length > 0) && suggested && stays && !early && !(found && gets.some(query => query.includes(text))),
      one.name, `recorded=${found === 1}${hints.length ? ` lists=${hints.length}` : ""}${suggested ? "" : " no card suggestions"}${stays ? "" : " earlier login changed"}`);
    await page.close();
  };
  const plainPost = cases.findIndex(one => one.name === "native POST");
  const queue = cases.map((one, index) => () => capture(one, index));
  const captures = Promise.all(Array.from({length: 9}, async () => { for (let job; (job = queue.shift());) await job(); }));

  // F4: the tab leaves the site and comes back. The other tab keeps its own step 1.
  const start = cases.findIndex(one => one.name === "native POST"), login = `https://a.example/login/${start}`;
  const begin = async text => { const page = await open(login); await page.type(text); await page.submit("enter"); await arrives(text); return page; };
  const keyOf = async text => Object.entries(await stored("vault-step1-username:")).find(([, value]) => value.username === text)?.[0];
  const other = await begin("otherx"), leaving = [["another site", "https://b.example/help"], ["another port", "https://a.example:8443/help"], ["an address Chrome hides", "http://b.example/help"], ["a browser page", "chrome://version"]];
  for (const [index, [name, away]] of leaving.entries()) {
    const text = `leave${index}x`, page = await begin(text), key = await keyOf(text), tab = key?.split(":")[1];
    await page.visit("https://a.example/password"); await page.reload();
    const kept = await keyOf(text) === key && Boolean(key);
    await page.visit(away); await page.back(); report(kept && !await keyOf(text), `typed step 1, ${name} and back`, `kept on its own site=${kept}`);
    // A Vault pick on step 1, as the worker stores it.
    const pick = `vault-login-next:${tab}`;
    await worker(`chrome.storage.session.set({${JSON.stringify(pick)}: {itemID: "00000000-0000-0000-0000-000000000001", origin: "https://a.example", time: Date.now()}})`);
    await page.visit("https://a.example/password"); const stays = pick in await stored("vault-login-next:");
    await page.visit(away); await page.back(); report(stays && !(pick in await stored("vault-login-next:")), `picked step 1, ${name} and back`, `kept on its own site=${stays}`);
    await page.close();
  }
  report(Boolean(await keyOf("otherx")), "another tab keeps its step 1");
  // Step 2 asks for the list of the account that was submitted, and of no other.
  for (const [index, name] of ["no method changed to POST by a window handler", "native, no method", "no method, a script opens step 2"].entries()) {
    const text = `step${index}x`, page = await open(`https://a.example/login/${cases.findIndex(one => one.name === name)}`);
    await page.type(text); await page.submit("enter"); if (index !== 1) await arrives(text); else await sleep(1500);
    const lists = () => passwordLists(`https://a.example/step2/${text}`);
    if (index < 2) await page.visit(`https://a.example/step2/${text}`); await send("Page.bringToFront", {}, page.session); await evaluate("document.querySelector('input').focus()", page.session);
    for (let i = 0; i < 40 && !lists().length; i++) await sleep(100);
    const list = lists()[0]; report(list?.field === "password" && list.usernameHint === (index !== 1 ? text : undefined) && list.showAll === (index !== 1 ? undefined : true), `step 2 after: ${name}`, `hint=${list?.usernameHint} showAll=${list?.showAll}`);
    await page.close();
  }
  await captures; // The rest stops the worker.

  // F5: nothing but the alarm removes an expired name after Chrome stopped the worker.
  const key = await keyOf("otherx"), alarm = await worker(`chrome.alarms.get(${JSON.stringify(key)})`), entry = (await stored(key))[key];
  report(Math.abs(alarm?.scheduledTime - entry.time - 300000) < 1000, "an alarm is set for five minutes after step 1");
  await worker(`(async () => { const key = ${JSON.stringify(key)}, value = (await chrome.storage.session.get(key))[key];
    await chrome.storage.session.set({[key]: {...value, time: Date.now() - 299000}}); await chrome.alarms.create(key, {when: Date.now() + 3000}); })()`);
  await send("ServiceWorker.enable", {}, other.session).catch(() => {});
  const running = async () => (await send("Target.getTargets")).targetInfos.find(t => t.type === "service_worker" && t.url.includes(extensionId));
  await send("Target.closeTarget", {targetId: (await running()).targetId}); await sleep(1000);
  const stopped = !await running(); await sleep(4500);
  report(stopped && !(key in await stored(key)), "the alarm removes the expired name after the worker stopped", `stopped=${stopped}`);
} finally {
  chrome.kill(); secure.close(); plain.close(); await sleep(300); fs.rmSync(work, {recursive: true, force: true, maxRetries: 5});
}
console.log(failed ? `${failed} failed` : "All passed"); process.exit(failed ? 1 : 0);
