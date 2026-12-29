async function runDetectionFixtures(fixtures, inlineSource) {
  const credential = {mode: "login", username: "public@example.com", password: "public-password"};
  const code = {mode: "code", code: "123456"};
  const results = [];
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  const assert = (value, message) => { if (!value) throw new Error(message); };
  // Each selection gets a current code, even when earlier fixtures ran slowly.
  const fill = (mode = "login", options = {}) => __vaultPageFields(mode, location.href,
    mode === "code" ? {...code, expiresAt: Date.now() + 30000} : credential, options);
  async function waitFor(condition, message) {
    const deadline = performance.now() + 10000;
    while (!condition()) {
      assert(performance.now() < deadline, message);
      await wait(25);
    }
  }
  async function mountFrame(sandboxed = false) {
    const frame = document.createElement("iframe");
    if (sandboxed) frame.setAttribute("sandbox", "allow-scripts");
    let loaded = false;
    frame.addEventListener("load", () => { loaded = true; }, {once: true});
    frame.srcdoc = fixtures.classic;
    document.body.replaceChildren(frame);
    await waitFor(() => loaded, "Login fixture iframe did not load");
    return frame;
  }
  function mount(name) {
    globalThis.__vaultInline?.dispose();
    delete globalThis.__vaultLoginSubmission;
    document.body.innerHTML = fixtures[name];
    if (name === "shadow") document.querySelector("#shadow-host").attachShadow({mode: "open"}).append(document.querySelector("template").content);
  }
  for (const [name, expected] of Object.entries({upcloud: [1, 1, 0], cloudflare: [1, 1, 0],
    "cloudflare-identifier": [1, 0, 0], "cloudflare-password": [0, 1, 0], "cloudflare-otp": [0, 0, 1],
    laravel: [1, 0, 0], classic: [1, 1, 0], "two-step": [1, 0, 0], "magic-link": [0, 0, 0],
    "split-otp": [0, 0, 6], shadow: [1, 1, 0], "explicit-get": [1, 1, 0], "no-form": [1, 1, 0], "class-names": [1, 1, 0]})) {
    mount(name);
    const found = __vaultDetectFields();
    assert(JSON.stringify([found.usernames.length, found.passwords.length, found.codeTargets.length]) === JSON.stringify(expected), `Classification: ${name}`);
    const before = document.querySelector("form")?.outerHTML;
    const events = [];
    for (const input of found.inputs) for (const type of ["input", "change"]) input.addEventListener(type, event => events.push([input, event.type, event.bubbles]));
    const outcome = fill(expected[2] ? "code" : "login", {submissionToken: "fixture"});
    if (["magic-link", "explicit-get"].includes(name)) assert(outcome.error, `Refusal: ${name}`);
    else {
      assert(outcome.filled, `Fill: ${name}: ${outcome.error}`);
      assert(found.passwords.every(el => el.value === credential.password), `Password: ${name}`);
      if (expected[2]) assert(found.codeTargets.map(el => el.value).join("") === code.code, `Code: ${name}`);
      assert(events.length > 0 && events.every(event => event[2]), `Events: ${name}`);
    }
    if (["upcloud", "laravel", "no-form"].includes(name)) assert(outcome.canSubmit === true, `Button submission: ${name}`);
    if (name === "upcloud") assert(document.querySelector("form").outerHTML === before, "Do not mutate the malformed form");
    results.push(name);
  }
  mount("upcloud"); document.querySelector("form").setAttribute("method", "invalid");
  assert(fill("login", {submissionToken: "fixture"}).canSubmit === true, "Unspecified effective method uses the site button");
  // Method-less forms submit as GET unless a script handles them (security-review/58).
  document.body.innerHTML = '<form action="/session"><input name="email" autocomplete="username"><input type="password" name="password" autocomplete="current-password"><button>Sign in</button></form>';
  let handled = 0; const spa = event => { event.preventDefault(); handled++; };
  document.querySelector("form").addEventListener("submit", spa);
  assert(fill().filled, "Method-less form is filled");
  document.querySelector("form").requestSubmit();
  assert(handled === 1 && document.querySelector("input[type=password]").value === credential.password, "Script-handled method-less form keeps the password");
  results.push("method-less-spa");
  document.querySelector("form").removeEventListener("submit", spa);
  // Without the page handler Vault still cancels navigation in capture.
  let blocked = false;
  document.querySelector("form").addEventListener("submit", event => { blocked = event.defaultPrevented; }, {once: true});
  document.querySelector("form").requestSubmit();
  assert(blocked && document.querySelector("input[type=password]").value === credential.password, "Unhandled method-less GET is stopped");
  results.push("method-less-get-guard");
  mount("explicit-get"); assert(!document.querySelector("input[type=password]").value, "GET starts empty");
  assert(fill().error && !document.querySelector("input[type=password]").value, "Explicit GET stays empty");
  mount("explicit-get"); document.querySelector("form").action = "javascript:throw new Error('React form unexpectedly submitted.')";
  assert(fill().error, "Explicit GET is refused even with a React action");
  mount("classic"); document.querySelector("input").value = "someone else";
  assert(fill().error && !document.querySelector("input[type=password]").value, "Preserve user input");
  mount("classic"); document.querySelector("form").action = "https://other.example.com/collect";
  assert(fill().error, "Refuse cross-origin action");
  mount("classic"); document.querySelector("input").addEventListener("input", () => {
    document.querySelector("input[type=password]").replaceWith(document.querySelector("input[type=password]").cloneNode());
  });
  assert(fill().filled && document.querySelector("input[type=password]").value === credential.password, "Fill replacement password after identifier event");
  mount("classic"); document.querySelector("input[type=password]").type = "text";
  document.querySelector("input#secret").autocomplete = "section-login current-password";
  assert(__vaultDetectFields().passwords.length === 1 && fill().filled, "Revealed password uses autocomplete tokens");
  document.body.innerHTML = '<input inputmode="numeric" maxlength="6">';
  assert(__vaultDetectFields().codeTargets.length === 1, "Numeric OTP shape");
  document.querySelector("input").placeholder = "Postal code";
  assert(__vaultDetectFields().codeTargets.length === 0, "Postal code is not an OTP");
  results.push("safety-and-replacement");
  // A password step without a username field: a chip and a hidden identifier (security-review/71).
  const automatic = change => {
    mount("step2-chip"); change?.(document.getElementById("chip"), document.getElementById("hiddenEmail"));
    const filled = Boolean(fill("login", {automaticPassword: true}).filled);
    assert(document.getElementById("secret").value === (filled ? credential.password : ""), "A refusal leaves the password empty");
    return filled;
  };
  assert(automatic(), "Chip and hidden identifier"); assert(automatic(chip => chip.remove()), "Hidden identifier alone");
  assert(automatic((chip, input) => input.remove()), "Chip alone"); assert(automatic((chip, input) => { input.remove(); chip.innerHTML = "Signed in as <b>public@</b><i>example.com</i>."; }), "An address split over inline elements reads as one");
  for (const [name, change] of Object.entries({
    "other chip": chip => { chip.textContent = "other@example.com"; }, "other hidden identifier": (chip, input) => { input.value = "other@example.com"; },
    "other data-email": chip => { chip.dataset.email = "other@example.com"; }, "longer local part": chip => { chip.innerHTML = "<b>evil-</b><span>public@example.com</span>"; },
    "longer domain": chip => { chip.textContent = "public@example.com.evil.com"; }, "invisible chip only": (chip, input) => { input.remove(); chip.style.visibility = "hidden"; },
    "transparent chip only": (chip, input) => { input.remove(); chip.parentElement.style.opacity = "0"; }, "nothing": (chip, input) => { chip.remove(); input.remove(); },
    "other aria-hidden chip": chip => { chip.textContent = "other@example.com"; chip.setAttribute("aria-hidden", "true"); },
  })) assert(!automatic(change), name);
  // Real layout: what a person reads as one address is one, however it is styled.
  const block = style => `<span style="display:${style}">`;
  const heading = (html, value) => automatic((chip, input) => { chip.parentElement.outerHTML = `<div id="shown">${html}</div>`; if (value) input.value = value; else input.remove(); });
  for (const [name, html] of Object.entries({
    "inline-block prefix": `evil-${block("inline-block")}public@example.com</span>`, "inline-block suffix": `${block("inline-block")}public@example.com</span>.evil.com`,
    "inline-flex prefix": `evil-${block("inline-flex")}public@example.com</span>`, "two boxes": `${block("inline-block")}evil-</span>${block("inline-block")}public@example.com</span>`,
    "flex items": `<div style="display:flex"><span>evil-</span> <span>public@example.com</span></div>`, "wrapped": `<div style="width:60px">evil-${block("inline-block")}public@example.com</span></div>`,
    "floats": `<div style="float:left">evil-</div><div style="float:left">public@example.com</div>`, "contents": `evil-${block("contents")}public@example.com</span>`,
  })) { assert(!heading(html), `${name} alone`); assert(!heading(html, "public@example.com"), `${name} beside a matching input`); }
  for (const [name, html] of Object.entries({
    "inline-block": `Signed in as ${block("inline-block")}public@example.com</span>`, "avatar": `<div style="display:flex;gap:12px"><span>P</span><span>public@example.com</span></div>`,
    "inline avatar": `<span style="display:inline-block;margin-right:12px">P</span>${block("inline-block")}public@example.com</span>`, "line break": "public@example.com<br>Not you?", "block below": "public@example.com<div>Not you?</div>",
    "contents": `${block("contents")}public@example.com</span>`, "screen reader text": `<span style="position:absolute;width:1px;height:1px;overflow:hidden">Account</span>${block("inline-block")}public@example.com</span>`,
  })) { assert(heading(html), `${name} alone`); assert(heading(html, "public@example.com"), `${name} beside a matching input`); }
  // A username that is no address.
  const admin = (html, value) => {
    mount("step2-chip"); document.getElementById("chip").parentElement.outerHTML = html;
    const input = document.getElementById("hiddenEmail"); if (value) input.value = value; else input.remove();
    return Boolean(__vaultPageFields("login", location.href, {...credential, username: "admin"}, {automaticPassword: true}).filled) && document.getElementById("secret").value === credential.password;
  };
  for (const html of ["<h2>Signed in as admin</h2>", "<p>Signed in as <b>admin</b>. <a href='#'>Not you?</a></p>", "<div style='display:flex;gap:4px'><span>Signed in as</span><span>admin</span></div>", "<div style='width:70px'>Signed in as <b>admin</b></div>", "<div>admin</div>"])
    assert(admin(html) && admin(html, "admin"), html);
  for (const html of ["<h2>Signed in as guest</h2>", "<h2>Signed in as administrator</h2>", "<h2>Signed in as <span style='display:inline-block'>evil-</span><span style='display:inline-block'>admin</span></h2>", "<div style='display:flex;gap:4px'><span>Signed in as</span><span>guest</span></div>"])
    assert(!admin(html) && !admin(html, "admin") && !document.getElementById("secret").value, html);
  // The name in a prompt, below its words, beside other items, and as the value of a field.
  const layouts = {
    prompt: name => `<h2>Enter your password for <strong>${name}</strong></h2>`, "plain prompt": name => `<h2>Enter your password for ${name}</h2>`,
    below: name => `<div><div>Signed in as</div><div>${name}</div></div>`, "line break": name => `<p>Signed in as<br>${name}</p>`, list: name => `<dl><dt>Username:</dt><dd>${name}</dd></dl>`,
    header: name => `<div style="display:flex;gap:12px"><b>Example</b><span>Signed in as ${name}</span></div>`, "far side": name => `<div style="display:flex;justify-content:space-between"><span>Signed in as</span><span>${name}</span></div>`,
    field: name => `<div><label>Username: <input autocomplete="username" readonly value="${name}"></label> <a href="/change">Edit</a></div>`,
    "field and button": name => `<div style="display:flex;gap:8px"><label>Username: <input autocomplete="username" readonly value="${name}"></label><button type="button">Modify</button></div>`,
    "field below": name => `<div><label for="shown-user">Username:</label><br><input id="shown-user" autocomplete="username" readonly value="${name}"> <a href="/change">Edit</a></div>`,
  };
  for (const [name, layout] of Object.entries(layouts)) {
    assert(admin(layout("admin")) && admin(layout("admin"), "admin"), `${name}: admin`);
    for (const other of ["guest", "administrator", "evil-admin"]) assert(!admin(layout(other)) && !admin(layout(other), "admin") && !document.getElementById("secret").value, `${name}: ${other}`);
  }
  assert(!admin(`${layouts.field("admin")}<p>Signed in as guest</p>`), "A field and another statement");
  for (const role of ["security", "help"]) for (const words of ["Signed in as", "Username:"]) assert(!admin(`<h2>${words} ${role}</h2>`) && !admin(`<h2>${words} ${role}</h2>`, "admin"), `${words} ${role}`);
  for (const html of ["<h2>Enter your password for <strong>admin</strong><span>2</span></h2>", "<h2>Enter your password for <span>evil-</span><strong>admin</strong></h2>", "<p>Continue as <strong>admin</strong><span>2</span></p>"]) assert(!admin(html), html);
  for (const html of ["<p><b>admin</b>'s password</p>", "<p>Continue as <b>admin</b></p>", "<p>Password for the <b>admin</b> account</p>"]) assert(admin(html) && admin(html, "admin"), html);
  const linked = (name, rest = "") => `<p>Signed in as <a href="/profile">Operations Team</a> (${name})${rest}</p>`;
  assert(admin(linked("admin")) && admin(linked("admin"), "admin"), "Linked name and username in brackets"); assert(admin(`<div style="width:120px">${linked("admin")}</div>`), "Wrapped linked name");
  for (const html of [linked("guest"), linked("administrator"), linked("admin", " Username: guest"), linked("admin") + "<p>Username: guest</p>", `<p>Signed in as <a href="/profile">guest</a> <a href="/switch">Switch</a> (admin)</p>`]) assert(!admin(html) && !admin(html, "admin"), html);
  const email = "public@example.com";
  for (const html of [`<header>Username: guest</header><main><div>${email}</div></main>`, `<header>Signed in as guest</header><main><div>${email}</div></main>`, `<div><div>Username: guest</div><div>${email}</div></div>`]) assert(!heading(html) && !heading(html, email), html);
  for (const html of [`<div>Signed in as Ada Lovelace</div><div>${email}</div>`, `<div>Signed in as</div><div>Ada Lovelace</div><div>${email}</div>`, `<p>Signed in as <b>Ada Lovelace</b><br>${email}</p>`]) assert(heading(html) && heading(html, email), html);
  for (const html of ["<h2>Sign in to the <strong>admin</strong> panel</h2>", "<p>The <b>admin</b> panel</p>", "<p>You must be signed in as <b>admin</b> to change this.</p>", "<p>The admin panel</p>", "<p>You must be signed in as admin to change this.</p>"]) assert(!admin(html) && admin(html, "admin"), html);
  // The page keeps the letter case the user typed.
  mount("cloudflare-password"); const typedEmail = document.querySelector("input[type=email]"); typedEmail.readOnly = false; typedEmail.value = "PUBLIC@example.com";
  assert(fill("login", {automaticPassword: true}).filled && typedEmail.value === "PUBLIC@example.com" && document.getElementById("password").value === credential.password, "Editable username in another letter case");
  results.push("step2-account-chip", "step2-account-text");
  mount("no-form");
  await mountFrame();
  assert(__vaultDetectFields().passwords.length === 1 && fill().filled, "Same-origin iframe fill");
  await mountFrame(true);
  assert(__vaultDetectFields().inputs.length === 0, "Opaque-origin iframe excluded");
  results.push("iframe-boundaries");
  // Synthetic transport keeps the selected public credential in the mock worker,
  // while the real detector, fill code and MutationObserver handle the DOM.
  const requests = []; let chosen = false, rejectPassword = false;
  globalThis.chrome = {runtime: {id: "fixture", getManifest: () => ({version: "fixture"}),
    getURL: path => `https://example.com/${path}`, onMessage: {addListener() {}, removeListener() {}},
    async sendMessage(message) {
      requests.push(message.action);
      if (message.action === "automatic-login" && chosen) return {filled: !rejectPassword && Boolean(fill("login", {automaticPassword: true}).filled)};
      if (message.action === "automatic-code" && chosen) return {filled: false};
      return {};
    }}};
  mount("two-step");
  assert(fill().filled, "Identifier choice"); chosen = true;
  (0, eval)(inlineSource);
  // WebKit can deliver mutations late. Advance only after the inline script
  // has handled each field, including the rejected attempt before replacement.
  const passwordFilled = () => document.querySelector("input[type=password]").value === credential.password;
  document.body.innerHTML = fixtures["cloudflare-password"];
  await waitFor(passwordFilled, "Identifier choice continues to password");
  requests.length = 0;
  document.body.innerHTML = fixtures["cloudflare-otp"];
  await waitFor(() => requests.includes("automatic-code") && requests.includes("open-inline"), "OTP is offered inline");
  assert(fill("code").filled, "OTP selection fills current code");
  mount("two-step"); requests.length = 0; rejectPassword = true;
  (0, eval)(inlineSource);
  document.body.innerHTML = fixtures["cloudflare-password"];
  await waitFor(() => requests.includes("automatic-login"), "Password continuation attempted before replacement");
  assert(!document.querySelector("input[type=password]").value, "Rejected password stays empty");
  rejectPassword = false;
  document.querySelector("input[type=password]").replaceWith(document.querySelector("input[type=password]").cloneNode());
  await waitFor(passwordFilled, "Rejected continuation retries replaced field");
  document.body.innerHTML = fixtures["magic-link"];
  await wait(300); const requestsAfterLink = requests.length;
  await wait(1100);
  assert(requests.length === requestsAfterLink, "Magic-link flow stops quietly");
  globalThis.__vaultInline.dispose();
  results.push("identifier-password-otp-flow", "failed-fill-retry", "magic-link-stop");
  const submit = () => __vaultPageFields("submit-login", location.href, {submissionToken: "fixture"});
  for (const name of ["upcloud", "cloudflare", "cloudflare-password", "laravel", "laravel-password", "no-form", "split-otp", "outside-button", "social-login"]) {
    mount(name);
    let submitted = 0;
    const form = document.querySelector("form"), button = document.querySelector("button");
    if (form) form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    else button.addEventListener("click", () => submitted++);
    if (name === "cloudflare") form.addEventListener("change", () => setTimeout(() => { button.disabled = false; }, 180));
    if (button.type === "button" && form) button.addEventListener("click", () => form.requestSubmit());
    const outcome = fill(name === "split-otp" ? "code" : "login", {submissionToken: "fixture"});
    assert(outcome.canSubmit, `Submission plan: ${name}: ${JSON.stringify(outcome)}`);
    const started = performance.now(), result = await submit();
    assert(result.submitted && submitted === 1, `Submit once: ${name}: ${JSON.stringify({result, submitted, elapsed: performance.now() - started, visibility: document.visibilityState})}`);
    assert((await submit()).error && submitted === 1, `Consumed capability: ${name}`);
    results.push(`submit-${name}`);
  }
  for (const kind of ["outside-click", "role-button", "shadow", "iframe"]) {
    mount(kind === "shadow" ? "shadow" : "outside-button");
    let root = document;
    if (kind === "iframe") root = (await mountFrame()).contentDocument;
    if (kind === "shadow") root = document.querySelector("#shadow-host").shadowRoot;
    const form = root.querySelector("form");
    let button = root.querySelector("button"), submitted = 0;
    if (kind === "outside-click") { button.removeAttribute("form"); button.type = "button"; }
    if (kind === "role-button") { button.outerHTML = '<a href="#submit" role="button">Sign in</a>'; button = root.querySelector("[role=button]"); }
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    if (["outside-click", "role-button"].includes(kind)) button.addEventListener("click", event => { event.preventDefault(); form.requestSubmit(); });
    assert(fill("login", {submissionToken: "fixture"}).canSubmit, `Plan: ${kind}`);
    assert((await submit()).submitted && submitted === 1, `Submit: ${kind}`);
    results.push(`submit-${kind}`);
  }
  for (const action of ["synchronous-submit", "delayed-submit", "shadow-submit", "detach", "navigate"]) {
    mount("cloudflare-otp");
    let root = document;
    if (action === "shadow-submit") {
      document.body.innerHTML = '<div id="otp-host"></div>';
      root = document.querySelector("#otp-host").attachShadow({mode: "open"}); root.innerHTML = fixtures["cloudflare-otp"];
    }
    const form = root.querySelector("form"), input = root.querySelector("input");
    let submitted = 0;
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    const original = location.href;
    input.addEventListener("input", () => {
      if (action === "synchronous-submit") form.requestSubmit();
      else setTimeout(() => {
        if (["delayed-submit", "shadow-submit"].includes(action)) form.requestSubmit();
        if (action === "detach") form.remove();
        if (action === "navigate") history.replaceState(null, "", "#done");
      }, 40);
    });
    const outcome = fill("code", {submissionToken: "fixture"});
    if (action === "detach") {
      // Removing the original form is not evidence that the site submitted it.
      assert(outcome.canSubmit, "Plan before detach");
      const result = await submit();
      assert(!form.isConnected && !result.submitted && /Submit the form/.test(result.error), "Manual submission after detach");
    } else if (outcome.canSubmit) assert((await submit()).submitted, `Site handled: ${action}`);
    assert(submitted === (action.includes("submit") ? 1 : 0), `No duplicate: ${action}`);
    history.replaceState(null, "", original);
    results.push(`otp-${action}`);
  }
  for (const reason of ["required", "invalid", "ambiguous", "get", "cross-origin", "override", "disabled"]) {
    mount("classic");
    const form = document.querySelector("form"), button = document.querySelector("button");
    let submitted = 0;
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    if (reason === "required") form.insertAdjacentHTML("beforeend", '<input required name="other">');
    if (reason === "invalid") document.querySelector("input").setCustomValidity("Public invalid fixture");
    if (reason === "ambiguous") button.after(button.cloneNode(true));
    if (reason === "get") form.method = "get";
    if (reason === "cross-origin") form.action = "https://other.example.com/collect";
    if (reason === "disabled") button.disabled = true;
    const outcome = fill("login", {submissionToken: "fixture"});
    if (reason === "override") button.setAttribute("formmethod", "get");
    if (outcome.canSubmit) assert((await submit()).error, `Manual: ${reason}`);
    assert(submitted === 0, `No unsafe submission: ${reason}`);
    if (["get", "cross-origin"].includes(reason)) assert(!document.querySelector("input[type=password]").value, `No unsafe fill: ${reason}`);
    results.push(`refuse-${reason}`);
  }
  mount("cloudflare-otp");
  document.querySelector("form").method = "get";
  assert(fill("code").error && !document.querySelector("input").value, "No OTP in explicit GET");
  for (const disabled of ["native", "aria"]) {
    mount("classic");
    const form = document.querySelector("form"), button = document.querySelector("button");
    let submitted = 0;
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    if (disabled === "native") button.disabled = true; else button.setAttribute("aria-disabled", "true");
    document.querySelector("input[type=password]").addEventListener("change", () => setTimeout(() => {
      button.disabled = false; button.removeAttribute("aria-disabled");
    }, 180));
    assert(fill("login", {submissionToken: "fixture"}).canSubmit, "Wait for control");
    assert((await submit()).submitted && submitted === 1, "Enabled after framework settle");
    results.push(`settle-${disabled}`);
  }
  for (const variant of ["manual", "auto-submit", "auto-fetch", "numeric-row", "hidden-marker"]) {
    mount("cloudflare-public-otp");
    const form = document.querySelector("form"), group = document.querySelector("[role=group]");
    const boxes = [...group.querySelectorAll("input")], hidden = document.querySelector('[aria-hidden="true"]');
    if (variant === "numeric-row") hidden.remove();
    if (["numeric-row", "hidden-marker"].includes(variant)) boxes.forEach(el => el.autocomplete = "off");
    if (variant === "hidden-marker") boxes.forEach(el => { el.removeAttribute("inputmode"); el.removeAttribute("pattern"); });
    let submitted = 0, inputEvents = 0, pageUpdate = false;
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    Object.defineProperty(HTMLInputElement.prototype, "value", {...descriptor, set(value) {
      assert(this !== hidden || pageUpdate, "Only the page writes the canonical code"); descriptor.set.call(this, value);
    }});
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    for (const box of boxes) box.addEventListener("input", () => {
      inputEvents++; assert(box.value.length === 1, "Fill each box with one digit");
      if (hidden.isConnected) { pageUpdate = true; hidden.value = boxes.map(el => el.value).join(""); pageUpdate = false; }
      if (boxes.every(el => el.value.length === 1)) {
        if (variant === "auto-submit") form.requestSubmit();
        if (variant === "auto-fetch") { submitted++; boxes.forEach(el => el.disabled = true); document.querySelector("button").disabled = true; }
      }
    });
    try {
      const detection = __vaultDetectFields();
      assert(detection.codeTargets.length === 6 && detection.codeTargets.every(el => boxes.includes(el)), `Visible split code: ${variant}`);
      assert(boxes.every(el => detection.classify(el) === "code"), `Focused split input: ${variant}`);
      const outcome = fill("code", {submissionToken: "fixture"});
      assert(outcome.filled && inputEvents === 6, `Fill digits: ${variant}`);
      assert(boxes.map(el => el.value).join("") === code.code, `Visible code: ${variant}`);
      if (hidden.isConnected) assert(hidden.value === code.code, "Page updates canonical code");
      if (outcome.canSubmit) assert((await submit()).submitted, `Submit code: ${variant}`);
      assert(submitted === 1, `Code submits once: ${variant}`);
    } finally { Object.defineProperty(HTMLInputElement.prototype, "value", descriptor); }
    results.push(`public-otp-${variant}`);
  }
  mount("unrelated-short-inputs");
  assert(__vaultDetectFields().codeFields.length === 0 && fill("code").error, "Unrelated short fields are not an OTP");
  assert([...document.querySelectorAll("input")].every(el => !el.value), "Unrelated fields remain empty");
  results.push("unrelated-short-inputs");
  // Styling class names ("bg-token-surface", "form-code") are not code hints; explicit OTP words are.
  mount("class-names");
  assert(__vaultDetectFields().codeFields.length === 0, "Styling class names are not verification-code hints");
  document.querySelector("form").insertAdjacentHTML("beforeend", '<input class="otp-input" inputmode="numeric" maxlength="6">');
  assert(__vaultDetectFields().codeFields.length === 1, "An explicit OTP class still counts");
  results.push("class-name-hints");
  // Payment cards: recognised from autocomplete tokens or labels, filled on a pick, never submitted.
  const card = {mode: "card", cardholderName: "Public Fixture", number: "4111111111111111", expMonth: "9", expYear: "2028", securityCode: "123", brand: "Visa"};
  const fillCard = () => __vaultPageFields("card", location.href, card, {submissionToken: "fixture"});
  for (const name of ["card-checkout", "card-labels"]) {
    mount(name);
    const found = __vaultDetectFields(), form = document.querySelector("form");
    let submitted = 0, events = 0;
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    form.addEventListener("change", () => events++);
    assert(found.cardForms.length === 1 && found.cardForms[0].length === (name === "card-checkout" ? 5 : 4), `Card fields: ${name}`);
    assert(found.usernames.length === 0 && found.passwords.length === 0 && found.codeTargets.length === 0, `Card fields are not login fields: ${name}`);
    assert(__vaultPageFields("inspect", location.href).mode === "card", `Card inspection: ${name}`);
    assert(__vaultPageFields("card", location.href, credential).error, `Login credential refused: ${name}`);
    const outcome = fillCard();
    assert(outcome.filled && !outcome.canSubmit, `Card fill: ${name}: ${JSON.stringify(outcome)}`);
    const value = selector => document.querySelector(selector).value;
    if (name === "card-checkout") {
      assert(value("#pan") === card.number && value("#holder") === card.cardholderName && value("#cvc") === "123", "Checkout values");
      assert(value("#month") === "9" && value("#year") === "2028", "Expiry selects");
      assert(value("#billing") === "", "Billing name stays empty");
      assert(events === 5, `Framework events: ${events}`);
    } else {
      assert(value("#f1") === card.cardholderName && value("#f2") === card.number && value("#f3") === "09 / 28" && value("#f4") === "123", "Label values");
      assert(value("#f5") === "", "Promo code stays empty");
    }
    await wait(50);
    assert(submitted === 0, `Card fill never submits: ${name}`);
    results.push(`card-${name}`);
  }
  for (const reason of ["get", "cross-origin", "other-number", "split-number"]) {
    mount("card-labels");
    const form = document.querySelector("form");
    if (reason === "get") form.method = "get";
    if (reason === "cross-origin") form.action = "https://other.example.com/pay";
    if (reason === "other-number") document.querySelector("#f2").value = "5555 5555 5555 4444";
    if (reason === "split-number") document.querySelector("#f2").insertAdjacentHTML("afterend", '<input name="card_number_2" autocomplete="cc-number">');
    assert(fillCard().error, `Card refusal: ${reason}`);
    assert(!document.querySelector("#f4").value && document.querySelector("#f2").value === (reason === "other-number" ? "5555 5555 5555 4444" : ""), `Card stays empty: ${reason}`);
    results.push(`card-refuse-${reason}`);
  }
  mount("card-labels");
  document.querySelector("#f2").addEventListener("input", event => { event.target.value = event.target.value.replace(/\D/g, "").replace(/(\d{4})(?=\d)/g, "$1 "); });
  document.querySelector("#f3").value = "09 / 28";
  assert(fillCard().filled && document.querySelector("#f2").value === "4111 1111 1111 1111", "Site formatting and matching values are kept");
  mount("cloudflare-otp");
  document.querySelector("form").insertAdjacentHTML("beforeend", '<input name="month" placeholder="Month"><input name="security_code" placeholder="Security code">');
  assert(__vaultDetectFields().cardFields.length === 0, "Generic month and security code need a card number");
  results.push("card-site-formatting", "card-weak-hints");
  const sent = [];
  globalThis.chrome = {runtime: {id: "fixture", getManifest: () => ({version: "fixture-card"}), getURL: path => `https://example.com/${path}`,
    onMessage: {addListener() {}, removeListener() {}}, async sendMessage(message) { sent.push(message); return {}; }}};
  mount("card-labels");
  (0, eval)(inlineSource);
  // A script focus() never opens card suggestions; only the user's own press or
  // Tab does (covered with trusted events in Tests/Chrome/inline-viewport.test.mjs).
  document.querySelector("#f2").focus();
  await wait(100);
  assert(!sent.some(message => message.action === "open-inline" && message.mode === "card"), "Script focus does not open the card picker");
  assert(!sent.some(message => message.action.startsWith("automatic-")), "Cards are never filled automatically");
  globalThis.__vaultInline.dispose();
  results.push("card-inline-picker");
  // Real-world unlabelled names and split expiry selects, and a combined expiry field.
  for (const name of ["card-unlabelled", "card-combined"]) {
    mount(name);
    const found = __vaultDetectFields(), form = document.querySelector("form");
    let submitted = 0;
    form.addEventListener("submit", event => { event.preventDefault(); submitted++; });
    assert(found.cardForms.length === 1 && found.cardForms[0].length === 5, `Card fields: ${name}: ${found.cardForms[0]?.length}`);
    assert(found.usernames.length === 0 && found.passwords.length === 0 && found.codeTargets.length === 0, `Card fields are not login fields: ${name}`);
    const outcome = fillCard();
    assert(outcome.filled && !outcome.canSubmit, `Card fill: ${name}: ${JSON.stringify(outcome)}`);
    const value = selector => document.querySelector(selector).value;
    if (name === "card-unlabelled") {
      assert(value("#cardholdername") === "Public Fixture" && value("#cardnumber") === card.number && value("#cvc") === "123", "Unlabelled values");
      assert(value("#exp_month") === "09" && value("#exp_year") === "28", `MM and YY selects: ${value("#exp_month")} ${value("#exp_year")}`);
    } else {
      assert(value("#first") === "Public" && value("#last") === "Fixture", "Split cardholder name");
      assert(value("#ccnum") === card.number && value("#exp") === "09/2028" && value("#code") === "123", `Combined expiry: ${value("#exp")}`);
    }
    await wait(20);
    assert(submitted === 0, `Card fill never submits: ${name}`);
    results.push(`card-${name}`);
  }
  // A checkout without a form groups card fields by section: the gift card's code and
  // expiry stay empty. One-word holder, MM / YY in five characters, duplicate refusal.
  mount("card-sections");
  {
    const found = __vaultDetectFields(), value = selector => document.querySelector(selector).value;
    const group = found.cardForms[0] ?? [];
    assert(found.cardForms.length === 1 && group.length === 5 && !group.some(el => el.closest("#gift")), `Card section: ${group.length}`);
    const outcome = __vaultPageFields("card", location.href, {...card, cardholderName: "Fixture"}, {submissionToken: "fixture"});
    assert(outcome.filled, `Section fill: ${JSON.stringify(outcome)}`);
    assert(value("#pan") === card.number && value("#exp") === "09/28" && value("#cvc") === "123", `Section values: ${value("#exp")}`);
    assert(value("#first") === "Fixture" && value("#last") === "", "One-word holder");
    assert(value("#gift-exp") === "" && value("#gift-cvc") === "", "Other section stays empty");
    mount("card-sections");
    document.querySelector("#cvc").insertAdjacentHTML("afterend", '<input id="cvc-2" autocomplete="cc-csc">');
    assert(fillCard().error && value("#pan") === "", "Two security codes in one section are refused");
    mount("card-sections");
    assert(__vaultPageFields("card", location.href, {...card, expMonth: "13"}).filled && value("#exp") === "", "Month 13 is not filled");
  }
  results.push("card-sections");
  // Common checkout names, each beside a card number field.
  const {cardRole} = __vaultDetectFields("helpers");
  const roles = [
    ['<input name="card-number">', "cc-number"], ['<input id="ccnum">', "cc-number"], ['<input name="cardNumber">', "cc-number"],
    ['<input name="creditCardNumber">', "cc-number"], ['<input name="cc_number" type="tel">', "cc-number"], ['<input autocomplete="billing cc-number">', "cc-number"],
    ['<input name="cardholdername">', "cc-name"], ['<input name="nameOnCard">', "cc-name"], ['<input name="ccname">', "cc-name"],
    ['<input name="exp-date">', "cc-exp"], ['<input name="expdate">', "cc-exp"], ['<input name="cc-exp">', "cc-exp"], ['<input name="expiry" placeholder="MM / YY">', "cc-exp"],
    ['<input name="cardExpiry">', "cc-exp"], ['<input name="cvc">', "cc-csc"], ['<input name="cvv2">', "cc-csc"], ['<input name="securityCode">', "cc-csc"], ['<input name="cid">', "cc-csc"],
    ['<select name="exp_month"><option>01</option></select>', "cc-exp-month"], ['<select name="expMonth"><option>01</option></select>', "cc-exp-month"],
    ['<select name="m"><option>MM</option><option>01</option></select>', "cc-exp-month"], ['<select name="y"><option>YYYY</option><option>2028</option></select>', "cc-exp-year"],
    ['<select name="cc-exp-year"><option>2028</option></select>', "cc-exp-year"],
    ['<input name="id-card-number">', null], ['<input name="sim-card-number">', null], ['<input name="gift-card-number">', null], ['<input name="customer">', null]
  ];
  for (const [html, role] of roles) {
    document.body.innerHTML = `<form action="/pay" method="post"><input name="cardnumber">${html}</form>`;
    const el = document.querySelector("form").lastElementChild;
    assert(cardRole(el) === role, `Card role for ${html}: ${cardRole(el)}`);
  }
  document.body.innerHTML = '<form action="/login" method="post"><input name="email" type="email"><input name="cid"><input name="month"><input type="password" name="password"></form>';
  assert(__vaultDetectFields().cardFields.length === 0 && __vaultDetectFields().passwords.length === 1, "A customer id without a card number is not a card field");
  results.push("card-real-world-names");
  // A form's named control shadows its properties: Stripe's card form holds
  // <input name="hidden">, so form.hidden is that input, not false (security-review/64).
  document.body.innerHTML = '<form class="ElementsApp"><input type="hidden" name="hidden"><input name="cardnumber" autocomplete="cc-number" placeholder="Card number"><input name="exp-date" autocomplete="cc-exp" placeholder="MM / YY"><input name="cvc" autocomplete="cc-csc" placeholder="CVC"><input type="hidden" name="hidden"></form>';
  {
    const found = __vaultDetectFields();
    assert(found.cardForms.length === 1 && found.cardForms[0].length === 3, `Clobbered form.hidden: ${found.cardForms[0]?.length}`);
  }
  results.push("card-clobbered-hidden");
  return results;
}

async function renderInlineFixture(html, inlineSource, pickerHTML, pickerScript, scheme) {
  globalThis.__vaultInline?.dispose();
  document.documentElement.style.colorScheme = scheme;
  Object.defineProperty(document, "visibilityState", {configurable: true, get: () => "visible"});
  document.body.innerHTML = `<style>:root{color-scheme:light dark;font:16px system-ui;background:light-dark(#f5f5f7,#1e1e1f);color:light-dark(#202024,#eee)}body{margin:24px}form,fieldset{max-width:360px;margin:0;padding:0;border:0}label,legend{display:block;margin:14px 0 6px}input:not([type=hidden]){box-sizing:border-box;display:block;width:100%;height:40px;padding:8px;border:1px solid #8886;border-radius:6px;background:light-dark(white,#2a2a2c);color:inherit}button{margin-top:16px;padding:8px 16px}</style>${html}`;
  if (document.querySelector("template")) document.querySelector("#shadow-host").attachShadow({mode: "open"}).append(document.querySelector("template").content);
  const rows = /cc-number|cc-given-name|Card number|cardnumber/i.test(html)
    ? "{status:'suggestions',mode:'card',suggestions:[{id:'public',name:'Public card',username:'Visa · •••• 1111 · 09/28'},{id:'public-2',name:'Public business card',username:'Amex · •••• 0005 · 03/29'}]}"
    : html.includes("data-step2=none") ? "{status:'suggestions',mode:'login',narrowed:true,totalCount:3,suggestions:[]}"
    : html.includes("data-step2=match") ? "{status:'suggestions',mode:'login',narrowed:true,totalCount:3,suggestions:[{id:'public',name:'Public fixture',username:'public@example.com'}]}"
    : "{status:'suggestions',suggestions:[{id:'public',name:'Public fixture',username:'public@example.com',recent:true}]}";
  const pickerMock = `globalThis.chrome={runtime:{connect(){return {onMessage:{addListener(fn){queueMicrotask(()=>fn(${rows}))}},onDisconnect:{addListener(){}},postMessage(m){if(m.action==='resize')parent.postMessage({fixtureHeight:m.height},'*')}}}}};`;
  const picker = pickerHTML.replace('<style>', `<style>:root{color-scheme:${scheme}!important}`).replace('<script src="picker.js"></script>', `<script>${pickerMock}${pickerScript.replaceAll('</script>', '<\\/script>')}</script>`);
  const create = document.createElement.bind(document);
  document.createElement = function(name, options) {
    const element = create(name, options);
    if (name === "iframe") element.srcdoc = picker;
    return element;
  };
  let receive;
  chrome.runtime.onMessage = {addListener(listener) { receive = listener; }, removeListener() {}};
  chrome.runtime.sendMessage = async message => message.action === "open-inline" ? {token: "fixture"} : {};
  // The extension worker passes the picker's height on; here the page does.
  if (globalThis.fixtureResize) removeEventListener("message", globalThis.fixtureResize);
  addEventListener("message", globalThis.fixtureResize = ({data}) => {
    if (Number.isFinite(data?.fixtureHeight)) receive({action: "resize-inline", token: "fixture", height: data.fixtureHeight}, {}, () => {});
  });
  (0, eval)(inlineSource);
  const detection = __vaultDetectFields();
  const field = detection.usernames[0] ?? detection.codeTargets[0] ?? detection.passwords[0] ?? detection.cardFields.find(el => el.tagName === "INPUT");
  field?.focus();
  globalThis.__vaultInline.inspectFocused();
  receive({action: "show-feedback", message: "Public fixture"}, {}, () => {});
  await new Promise(resolve => setTimeout(resolve, 350));
  document.createElement = create;
  const open = [...document.querySelectorAll("[popover]")].some(host => host.matches(":popover-open"));
  // Card suggestions need a real user gesture, which page script cannot make.
  const cardPage = /cc-number|cc-given-name|Card number|cardnumber/i.test(html);
  if (!cardPage && !open) throw new Error("Inline capture is missing its picker");
  if (cardPage && open) throw new Error("Card picker opened without a user gesture");
}
