globalThis.chrome ??= globalThis.browser;
const token = location.hash.slice(1);
const status = document.getElementById("status");
const unlock = document.getElementById("unlock");
const entries = document.getElementById("entries");
const more = document.getElementById("more");
const panel = document.getElementById("panel");
const retry = document.getElementById("retry");
const port = chrome.runtime.connect({name: `vault-inline:${token}`});
let active = true, connected = true;
// Rows withdrawn because the user typed on; they stay on screen until the next list.
let withdrawn = false;
// A login list is on screen, so the next one can be a refinement of it.
let refinable = false;
let rowCount = 0, totalCount = 0, rowNoun = "logins";
const icons = new Map();
// Clickjacking guard (security-review/58). A row, Unlock or tool click counts only
// when the picker has shown the same content for settleMs. In Chrome the frame
// must also be reported unoccluded (IntersectionObserver v2) for that time, and
// still be after one more observer period. Anything the page paints over the
// frame, including a pointer-events:none overlay in the top layer, resets it.
const settleMs = 500, observerDelay = 100;
let shownAt = Date.now(), visibleSince = 0, generation = 0, occlusionTracking = false, pending = false;
try {
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      // The whole part inside this frame must be on screen. Clipping by the frame
      // itself (a late resize) is not covering; the viewport or page content is.
      const box = entry.boundingClientRect, seen = entry.intersectionRect;
      const whole = seen.width >= Math.min(box.width, innerWidth) - 1 && seen.height >= Math.min(box.height, innerHeight) - 1;
      if (entry.isVisible === true && whole) visibleSince ||= Date.now();
      else visibleSince = 0;
    }
  }, {threshold: [0, 0.25, 0.5, 0.75, 0.9, 0.99, 1], trackVisibility: true, delay: observerDelay});
  occlusionTracking = observer.trackVisibility === true;
  if (occlusionTracking) observer.observe(document.body); else observer.disconnect();
} catch { occlusionTracking = false; }
function settled(now) {
  if (now - shownAt < settleMs) return false;
  return !occlusionTracking || (visibleSince > 0 && now - visibleSince >= settleMs);
}
function refuse() {
  status.classList.toggle("error", false);
  status.textContent = "Vault was covered or just changed. Look, then click again.";
  resize();
}
// Runs action() only for a click on a picker that was visibly settled. In Chrome
// the decision waits one more observer period, so an overlay shown just before
// the click is seen as well.
function confirmVisible(action) {
  const clicked = Date.now(), current = generation;
  if (pending) return;
  if (!settled(clicked)) { refuse(); return; }
  if (!occlusionTracking) { action(); return; }
  pending = true;
  setTimeout(() => {
    pending = false;
    if (current !== generation) return;
    if (visibleSince > 0 && visibleSince <= clicked - settleMs) action(); else refuse();
  }, observerDelay + 80);
}
const tools = document.createElement("div"); panel.append(tools);
function actionButton(label, action, extra = {}) {
  const button = document.createElement("button"); button.className = "entry"; button.textContent = label;
  button.addEventListener("click", event => {
    if (!event.isTrusted || !active) return;
    confirmVisible(() => {
      active = false; button.disabled = true;
      status.textContent = action === "save" ? "Saving…" : action === "generate" ? "Generating…" : "Checking…";
      port.postMessage({action, ...extra});
    });
  });
  return button;
}
// The list holds only the step-1 username's logins. This asks for the host's other logins.
function showAllButton() {
  const button = document.createElement("button"); button.className = "entry all"; button.textContent = "Show all";
  button.addEventListener("click", event => {
    if (!event.isTrusted || !active || withdrawn) return;
    confirmVisible(() => {
      active = false; button.disabled = true; refinable = false;
      port.postMessage({action: "show-all"});
    });
  });
  return button;
}
function passwordTools(message) {
  tools.replaceChildren();
  if (message.passwordTools) tools.append(actionButton("Generate password", "generate"));
  if (message.canSave) tools.append(actionButton("Save password…", "prepare-save"));
}

// The height that shows every row. Only the rows scroll, inside whatever part of it the
// frame has: a new frame is 60px high and the page's visible area limits it later.
function panelHeight() {
  const hidden = totalCount - rowCount;
  more.textContent = hidden > 0 ? `Showing ${rowCount} of ${totalCount} · type a username to narrow` : `${rowCount} ${rowNoun} · scroll to see all`;
  more.hidden = hidden <= 0;
  const list = entries.getBoundingClientRect().height, content = Math.max(list, entries.scrollHeight);
  let rest = panel.getBoundingClientRect().height - list;
  const height = Math.max(40, Math.ceil(rest + content));
  if (more.hidden && rowCount > 0 && height > innerHeight + 1) {
    // The rows do not fit. This line takes space from them and is not part of the request,
    // so it goes away once the frame is high enough.
    more.hidden = false;
    rest = panel.getBoundingClientRect().height - entries.getBoundingClientRect().height;
  }
  entries.style.maxHeight = `${Math.max(36, innerHeight - rest)}px`;
  return height;
}
function resize() {
  // The height goes to the content script only through the extension worker.
  // A page message would tell the page how many rows match and whether Vault
  // is locked. After a disconnect the picker shows fixed text; its height is
  // sent with the disconnect notice below.
  const height = panelHeight();
  if (connected) {
    try { port.postMessage({action: "resize", height}); } catch { /* Disconnect handler owns recovery. */ }
  }
}
new ResizeObserver(resize).observe(panel);
addEventListener("resize", resize);
retry.addEventListener("click", event => {
  if (event.isTrusted) confirmVisible(() => parent.postMessage({action: "vault-picker-retry"}, "*"));
});
function buttons() { return [...document.querySelectorAll("button")].filter(button => !button.hidden && !button.disabled); }
unlock.addEventListener("click", event => {
  if (!event.isTrusted || !active) return;
  confirmVisible(() => {
    active = false; unlock.disabled = true; status.textContent = "Unlocking Vault…";
    port.postMessage({action: "unlock"});
  });
});
addEventListener("keydown", event => {
  if (event.key === "Escape") { event.preventDefault(); port.postMessage({action: "close"}); }
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    const rows = buttons(); if (!rows.length) return;
    event.preventDefault();
    const index = rows.indexOf(document.activeElement);
    rows[(index + (event.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length].focus();
  }
});
// Entering the iframe with ArrowDown/Tab focuses a row; receiving suggestions
// while the user types in the page must never steal their keyboard focus.
addEventListener("focus", () => { if (document.activeElement === document.body) buttons()[0]?.focus(); });
function keyIcon() {
  const icon = document.createElement("span"); icon.className = "icon"; icon.setAttribute("aria-hidden", "true");
  // Local fallback. Optional website icons arrive from Vault via its configured server.
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 24 24");
  const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  circle.setAttribute("cx", "8"); circle.setAttribute("cy", "8"); circle.setAttribute("r", "4.5");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path"); path.setAttribute("d", "m11.3 11.3 8.2 8.2h2v-3h-3v-3h-3");
  svg.append(circle, path); icon.append(svg); return icon;
}
function cardIcon() {
  const icon = document.createElement("span"); icon.className = "icon"; icon.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"); svg.setAttribute("viewBox", "0 0 24 24");
  const body = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  for (const [key, value] of Object.entries({x: "3", y: "5.5", width: "18", height: "13", rx: "2.5"})) body.setAttribute(key, value);
  const stripe = document.createElementNS("http://www.w3.org/2000/svg", "path"); stripe.setAttribute("d", "M3 10h18M6.5 15h4");
  svg.append(body, stripe); icon.append(svg); return icon;
}
function countRows(rows, total = rows, noun = "logins") { rowCount = rows; totalCount = total; rowNoun = noun; }
port.onMessage.addListener(message => {
  if (message.status === "filtering") {
    // The user typed on. Drop a pending click now; the rows cannot be picked any more.
    generation++; withdrawn = true; return;
  }
  // New content restarts the settle time; a pending click on old content is dropped.
  // The one exception is the user's own typing narrowing a login list that has already
  // been visible for the settle time: it drops the pending click but keeps that time.
  const refinement = message.status === "suggestions" && message.mode === "login" && message.filterUpdate === true &&
    refinable && settled(Date.now());
  if (message.status !== "icon") { generation++; if (!refinement) shownAt = Date.now(); }
  if (!["icon", "tools"].includes(message.status)) { withdrawn = false; refinable = false; countRows(0); }
  status.classList.toggle("error", message.status === "error");
  retry.hidden = message.status !== "error";
  if (message.status === "tools") {
    passwordTools(message);
  } else if (message.status === "save-review") {
    active = true; unlock.hidden = true; entries.replaceChildren(); tools.replaceChildren(); icons.clear();
    status.textContent = message.website;
    if (message.canCreate) {
      const account = document.createElement("input"); account.type = "text"; account.placeholder = "Username or email";
      account.setAttribute("aria-label", "Username or email"); account.autocomplete = "off";
      account.value = message.username ?? ""; account.maxLength = 1024;
      account.style.cssText = "font:inherit;width:100%;padding:10px;border:1px solid #888;border-radius:8px;background:transparent;color:inherit";
      account.readOnly = Boolean(message.username);
      tools.append(account);
      const save = document.createElement("button"); save.className = "entry"; save.textContent = "Save login";
      save.addEventListener("click", event => {
        if (!event.isTrusted || !active) return;
        if (!account.value) { account.focus(); return; }
        confirmVisible(() => {
          active = false; save.disabled = true; status.textContent = "Saving…";
          port.postMessage({action: "save", username: account.value});
        });
      });
      tools.append(save);
    } else {
      for (const item of message.suggestions) {
        const button = actionButton(`Update ${item.name} · ${item.username}`, "save", {itemID: item.id});
        tools.append(button);
      }
    }
    tools.append(actionButton("Not now", "close"));
  } else if (message.status === "password-filled") {
    active = true; status.textContent = "Password filled. Submit the form, then confirm saving.";
  } else if (["saved", "expired"].includes(message.status)) {
    active = false; unlock.hidden = true; entries.replaceChildren(); tools.replaceChildren();
    status.textContent = message.message || (message.status === "saved" ? "Saved in Vault" : "This save expired.");
  } else if (message.status === "suggestions") {
    active = true; passwordTools(message);
    const hadFocus = document.hasFocus();
    // A row that stays in the list keeps its icon while the user types.
    const drawn = refinement ? new Map(icons) : new Map();
    unlock.hidden = true; entries.replaceChildren(); entries.scrollTop = 0; icons.clear();
    const cards = message.mode === "card";
    if (cards && (!occlusionTracking || !message.recipient)) {
      active = false; status.textContent = "Card filling is unavailable here."; resize(); return;
    }
    refinable = message.mode === "login";
    const narrowed = message.mode === "login" && message.narrowed === true;
    // A narrowed list has its own way to the other logins; the count line is for cut rows.
    countRows(message.suggestions.length, narrowed ? undefined : message.totalCount, cards ? "cards" : "logins");
    const destination = cards ? `Fills into ${message.recipient}` : "";
    status.textContent = message.suggestions.length || message.passwordTools ? "" : cards ? "No card in Vault." : "No matching login.";
    for (const item of message.suggestions) {
      const button = document.createElement("button"); button.className = "entry";
      const labels = document.createElement("span"); labels.className = "labels";
      const name = document.createElement("span"); name.className = "name"; name.textContent = item.name;
      const username = document.createElement("span"); username.className = "username"; username.textContent = item.username;
      labels.append(name, username);
      if (cards) {
        const recipient = document.createElement("span");
        recipient.className = "recipient"; recipient.textContent = destination;
        labels.append(recipient);
      }
      button.setAttribute("aria-label", [item.name, item.username, destination, item.related ? "Related website" : "", item.recent ? "Used for this login" : ""].filter(Boolean).join(", "));
      const icon = cards ? cardIcon() : drawn.get(item.id) ?? keyIcon();
      if (!cards) icons.set(item.id, icon);
      button.append(icon, labels);
      button.addEventListener("click", event => {
        if (!event.isTrusted || !active || withdrawn) return;
        confirmVisible(() => {
          active = false; status.textContent = "Filling…"; entries.replaceChildren(); countRows(0); refinable = false;
          port.postMessage({action: "select", itemID: item.id});
        });
      });
      entries.append(button);
    }
    if (narrowed) entries.append(showAllButton());
    if (hadFocus) entries.querySelector("button")?.focus();
  } else if (message.status === "icon") {
    const icon = icons.get(message.itemID);
    if (icon && typeof message.data === "string" && message.data.length <= 16000 && /^[A-Za-z0-9+/]+={0,2}$/.test(message.data)) {
      const image = document.createElement("img"); image.alt = "";
      image.src = `data:image/png;base64,${message.data}`;
      image.addEventListener("load", () => icon.replaceChildren(image));
    }
  } else if (message.status === "locked") {
    icons.clear(); tools.replaceChildren();
    entries.replaceChildren(); status.textContent = ""; unlock.hidden = false; unlock.disabled = false; active = true;
  } else if (message.status === "error") {
    icons.clear(); tools.replaceChildren();
    entries.replaceChildren(); status.textContent = message.message; unlock.hidden = true; active = false; retry.hidden = false;
  }
  resize();
});
port.onDisconnect.addListener(() => {
  connected = false; active = false; refinable = false; countRows(0); icons.clear(); tools.replaceChildren(); entries.replaceChildren(); unlock.hidden = true;
  generation++; shownAt = Date.now();
  status.textContent = "Connection interrupted."; status.classList.add("error"); retry.hidden = false;
  // Fixed text only: this height says nothing about rows or lock state.
  parent.postMessage({action: "vault-picker-disconnected", height: panelHeight()}, "*");
});

// Read the desktop app's existing session without triggering biometrics.
unlock.hidden = true;
status.textContent = "Loading…";
port.postMessage({action: "load"});
