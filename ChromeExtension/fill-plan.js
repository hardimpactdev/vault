// Resolve targets without writing or dispatching page events.
globalThis.__vaultFillPlan = (() => {
  function select(operation, options, detection) {
    const {passwords, usernames, codeFields} = detection;
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement || focused?.contentDocument?.activeElement) focused = focused.shadowRoot?.activeElement ?? focused.contentDocument.activeElement;
    const requested = operation.replace(/^inspect-/, "");
    if (requested === "card-frame" || requested === "card-top") {
      const frame = globalThis.__vaultCardPlan.frameTargets(detection, focused, requested === "card-frame", options);
      return {mode: "card", partial: true, ...frame};
    }
    const cardForm = detection.cardForms.length > 1 ? detection.cardForms.find(group => group.includes(focused)) : detection.cardForms[0];
    const mode = operation === "inspect"
      ? (detection.cardFields.includes(focused) ? "card" : codeFields.length ? "code" : passwords.length || usernames.length || !detection.cardForms.length ? "login" : "card")
      : operation === "inspect-password" ? "login" : requested;
    if (operation === "inspect-password" && (passwords.length !== 1 || passwords[0].value || codeFields.length)) return {error: "No empty password continuation field."};
    let targets = [];
    if (mode === "card") {
      if (!cardForm) return {error: detection.cardForms.length ? "Several card forms found. Focus the card number field and try again." : "No card fields found. Focus the card number field and try again."};
      targets = cardForm;
    } else if (mode === "code") {
      targets = detection.codeTargets;
      if (!targets.length) return {error: "No unambiguous verification-code field found. Focus the code field and try again."};
    } else {
      if (passwords.length > 1) return {error: "Several password fields found. Vault does not fill password-change forms yet."};
      const password = passwords[0];
      const sameForm = usernames.filter(el => !password || (el.form === password.form && el.ownerDocument === password.ownerDocument));
      if (sameForm.length === 1) targets.push(sameForm[0]);
      if (password) targets.push(password);
      if (!targets.length) return {error: "No login fields found. Open the login form, then click Vault again."};
    }
    return {mode, targets};
  }

  function inspect(operation, options) {
    const detection = globalThis.__vaultDetectFields();
    const selection = select(operation, options, detection);
    if (selection.error) return selection;
    // A split code may have only one labelled box. Check every selected box.
    if (!selection.targets.every(globalThis.__vaultFormPolicy.allowedAction)) {
      return {error: "This form submits to another website. Vault has not filled it."};
    }
    return {...selection, detection};
  }

  // Text the user typed stays, except in the username field an inline pick was made for.
  function keepsText(el, value, {replaceTarget, detection}) {
    return Boolean(el.value) && el.value !== value && !(el === replaceTarget && detection.classify(el) === "username");
  }

  // The account a password step shows (security-review/14, 71). An automatic fill needs one
  // sign of the expected account and no sign of another.
  const normalized = value => String(value ?? "").normalize("NFC").replace(/\p{Cf}/gu, "").trim().toLowerCase();
  // A hidden or unlabelled input that carries the account, by what the page declares. A whole
  // name counts, not a part of it: "user[email]" and "hiddenEmail", not "login_challenge".
  function accountInput(el) {
    if (!["hidden", "text", "email", "tel", ""].includes(el.type)) return false;
    if (el.type === "email" || String(el.autocomplete ?? "").toLowerCase().split(/\s+/).some(token => ["username", "email"].includes(token))) return true;
    return [el.name, el.id].some(value => {
      const words = String(value ?? "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join(" ");
      return !/^(remember|is|has) /.test(words) &&
        /(^| )(user ?name|user|login|e ?mail( address)?)$|^((account|user|login|profile|hidden) )*identifier$/.test(words);
    });
  }
  // Every address in displayed text, whole: "evil-user@example.com" and
  // "user@example.com.evil.com" are other addresses than "user@example.com".
  function addresses(text) {
    return text.split(/[\s<>()[\],;:"\u201c\u201d\u00ab\u00bb]+/).filter(part => part.includes("@"))
      .map(part => normalized(part.replace(/^(['\u2018])(.*)['\u2019]$/, "$2").replace(/[.!?\u2026]+$/, "")));
  }
  // A gap that is narrower than most word spaces and has no space in the page's text. An
  // address on both sides of it is read as one.
  const thin = "\u2009";
  // Marks that page text cannot hold, because its spaces are collapsed and these are removed:
  // a space at the edge of a box, a space at the edge of a link or button, a form field around
  // its value, and an inline element around its whole text.
  const boxEdge = "\u2002", linkEdge = "\u2003", field = "\ufffc", whole = "\u2061";
  const clean = value => value.replace(/[\ufffc\u2061]/g, "").trim().replace(/\s+/g, " ");
  // What stands between two pieces of text, by where they are on screen: styles such as
  // inline-block and flex split elements that a person reads as one word, and the reverse.
  function separator(before, after, space, broke) {
    if (!before) return "";
    const height = Math.min(before.height, after.height);
    const sameRow = Math.min(before.bottom, after.bottom) - Math.max(before.top, after.top) > height / 2;
    const gap = Math.max(before.left, after.left) - Math.min(before.right, after.right);
    if (sameRow && gap < height * (space && !broke ? 0.05 : 0.12)) return "";
    const apart = space || gap >= height * 0.35 ? " " : thin;
    if (broke) return sameRow && gap < height * 1.5 ? apart : "\n";
    // Without a space, text that continues on the next row was wrapped inside a word.
    return sameRow || space ? apart : "";
  }
  // For screen readers only: a box of at most one pixel that hides the rest.
  function clipped(el, css) {
    const box = el.getBoundingClientRect();
    return css.overflow !== "visible" && (box.width <= 1 || box.height <= 1);
  }
  // The displayed lines of a document and its open shadow roots.
  function displayedLines(doc, rendered) {
    const view = doc.defaultView ?? globalThis;
    let text = "", last = null, space = false, broke = false, edge = "";
    function append(boxes, value, before) {
      const between = separator(last, boxes[0], before, broke);
      text += (between === " " && edge ? edge : between) + value;
      last = boxes.at(-1); space = broke = false; edge = "";
    }
    // The value of a field stands where a person reads it: "Username: [admin] Edit".
    function addField(el) {
      const box = el.getBoundingClientRect();
      if (el.type === "hidden" || !rendered(el) || !(box.width > 0 && box.height > 0)) return;
      const readable = el.tagName === "INPUT" ? ["text", "email", "tel", "url", "number", "search", ""].includes(el.type) : el.tagName === "SELECT";
      const value = el.tagName === "SELECT" ? el.selectedOptions?.[0]?.textContent : el.value;
      append([box], field + (readable ? clean(value ?? "") : "") + field, space);
    }
    function add(node, marked) {
      const {data} = node, start = data.search(/\S/);
      if (start < 0) { space ||= data !== ""; return; }
      const range = doc.createRange();
      range.setStart(node, start); range.setEnd(node, data.trimEnd().length);
      const boxes = [...range.getClientRects()].filter(box => box.width > 0 && box.height > 0);
      if (!boxes.length) return;
      append(boxes, marked ? whole + clean(data) + whole : clean(data), space || start > 0);
      space = /\s$/.test(data);
    }
    function walk(el, shown) {
      const css = view.getComputedStyle(el), {display} = css;
      if (display === "none") return;
      // A contact link names the site's address, not the account.
      const contact = el.tagName === "A" && /^mailto:/i.test(el.getAttribute("href") ?? "");
      if (el.tagName === "BR" || contact || clipped(el, css)) { broke = true; return; }
      if (["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName)) { addField(el); return; }
      const inline = /^(inline|contents|ruby)/.test(display);
      const action = ["A", "BUTTON", "SUMMARY"].includes(el.tagName) || ["button", "link"].includes(el.getAttribute("role"));
      const crossed = () => { broke ||= !inline; if (!/^(inline|contents)$/.test(display)) edge = boxEdge; else if (action) edge ||= linkEdge; };
      // An element with display: contents has no box of its own.
      if (display !== "contents") shown = rendered(el);
      crossed();
      const slotted = el.tagName === "SLOT" ? el.assignedNodes({flatten: true}) : [];
      for (const node of slotted.length ? slotted : (el.shadowRoot ?? el).childNodes) {
        if (node.nodeType === 3) { if (shown) add(node, display === "inline" && el.childNodes.length === 1); }
        else if (node.nodeType === 1) walk(node, shown);
      }
      crossed();
    }
    walk(doc.documentElement, true);
    return text.split("\n");
  }

  // A sentence starts a line or a box, or follows a sentence, also behind a symbol. Not a link:
  // "You must be [signed in as admin]" states nothing.
  const opening = "(?:^|[.!?,;:|\u00b7\u2022]\\s+|[(\u2002\u2009]\\s*|\\s[-\u2013\u2014]\\s+)(?:[^\\p{L}\\p{N}\\s\ufffc]+\\s*)?";
  const sentence = (...forms) => new RegExp(`${opening}(?:${forms.join("|")})(?=(.*)$)`, "gu");
  // "Signed in as admin", "You are logged in as admin. Not you?", "Username: admin".
  const statement = sentence("(?:you(?: are|['\u2019]re) )?(?:(?:currently|already|now) )?(?:signed|logged|signing|logging)[ -]in as\\s?:?(?=\\s|$)",
    "(?:(?:je|u) bent |du bist |sie sind )?(?:ingelogd|aangemeld|eingeloggt|angemeldet) als\\s?:?(?=\\s|$)",
    "(?:user ?name|user|account|gebruikersnaam|gebruiker|benutzername|benutzer|konto)\\s?:");
  // "Enter your password for admin".
  const prompt = sentence("(?:please )?(?:(?:enter|type|provide|confirm|verify|re-?enter) )?(?:(?:your|the) )?(?:current )?password for(?: (?:the )?(?:account|user(?: ?name)?):?(?=\\s))?(?=\\s|$)",
    "(?:(?:voer|vul) )?(?:(?:je|uw|het) )?wachtwoord (?:in )?voor(?=\\s|$)", "(?:(?:geben sie|gib) )?(?:(?:ihr|dein|das) )?passwort f\u00fcr(?=\\s|$)");
  // What can follow the name on its line: a way out, or where the account is signed in.
  const aside = /\s+(?:(?:on|at|to|with|via|for|op|bij|bei|auf|mit)\s|not (?:you|\S+\?)|edit|modify|switch|change|sign ?out|log ?out|use (?:another|a different)|niet (?:jij|u)|nicht (?:du|sie)|uitloggen|afmelden|abmelden|wechseln|wijzig|bewerk|bearbeiten|\u00e4ndern|(?:ein|in)$).*$/u;
  // Words where a name could stand: "Signed in as an administrator", "Username: Edit", "Enter
  // your password for this site".
  const noName = new RegExp("^(?:an?|the|your|this|that|these|each|every|any|another|someone|somebody|part of|usual|expected|long|soon|well|of|to|and|or|if|before|" +
    "edit|modify|change|switch|forgot|required|optional|need|help|enter|create|sign|log|password|security|verification|confirmation|access|authentication|" +
    "een|de|het|je|uw|dit|deze|wijzig|bewerk|wachtwoord|vergeten|eine?|einen|der|die|das|den|dein|ihr|diese|\u00e4ndern|bearbeiten|passwort)(?![\\p{L}\\p{N}_@.+-])", "u");
  const greeting = /^(?:welcome(?: back|(?! back))|hi|hello|hey|welkom(?: terug|(?! terug))|hallo|willkommen(?: zur\u00fcck|(?! zur\u00fcck)))[,!]?\s+/u;
  // A line about signing in, and words that make it advice or a condition instead.
  const signIn = /\b(?:password|passcode|wachtwoord|passwort|account|user ?name|sign(?:ed|ing)?[ -]in|log(?:ged|ging)?[ -]in|continue|ingelogd|angemeldet)\b/u;
  const advice = /\b(?:must|if|unless|only|not|never|cannot|ask|contact|reset|forgot|change|moet|vraag|muss|m\u00fcssen|wenn)\b/u;
  const fields = /\ufffc[^\ufffc]*\ufffc/gu;
  // What one line says about the account: true, false, or nothing. A name stands on the line
  // below when this line ends before it.
  function lineSigns(lines, i, username) {
    const line = lines[i], below = n => normalized(lines[i + n] ?? "");
    const found = addresses(line.replaceAll(thin, "").replaceAll(whole, "").replace(fields, " "));
    if (found.length) return found.map(address => address === username);
    const is = name => name === username || name.replace(/[\s.,!?;:)\u2026\u25be\u25bc\u203a]+$/u, "") === username;
    const names = text => is(text) || is(text.replace(aside, ""));
    const firstWords = text => text.split(/[.,;!?\u2026]+(?:\s|$)|\s[|\u00b7\u2022\u2013\u2014-]\s|\s*\(/u)[0].trim();
    function named(text, site) {
      // A field after the words holds the whole name; what follows it is another thing.
      const value = text.match(/^\s*\ufffc([^\ufffc]*)\ufffc/u)?.[1];
      if (value !== undefined) return value ? [value === username] : [];
      const stated = text.split(/[\ufffc\u2002\u2003]/u).map(part => part.trim()).find(Boolean) ?? "", name = firstWords(stated);
      const inBrackets = text.match(/^[^()]*\(([^()]+)\)/u)?.[1];
      if (names(stated) || names(name) || (inBrackets && is(inBrackets.trim()))) return [true];
      return !name || noName.test(name) || (site && namesSite(name)) ? [] : [false];
    }
    const words = normalized(line), signs = [];
    for (const [form, site] of [[statement, false], [prompt, true]])
      for (const [, rest] of words.matchAll(form)) {
        const inline = rest.trim() !== "", said = named(inline ? rest : below(1), site);
        // An account card: a person's name, and the address of the account right below it.
        const card = said[0] === false && username.includes("@") && names(below(inline ? 1 : 2));
        signs.push(...(card ? [true] : said));
      }
    if (signs.length) return signs;
    // The name alone, maybe after a greeting or beside its initial. A username can be an
    // ordinary word, and a greeting can show a person's name, so other text says nothing.
    for (const part of words.split(fields)) {
      const alone = part.trim(), greeted = alone.replace(greeting, "");
      if (names(greeted) || (greeted !== alone && names(firstWords(greeted))) || (alone[0] === username[0] && names(alone.replace(/^\S\s+/u, "")))) return [true];
    }
    // The name as an element of its own, inside a sentence about signing in.
    if (!signIn.test(words) || advice.test(words)) return [];
    const parts = line.replaceAll(thin, "").split(whole), beside = "[\\p{L}\\p{N}_@+\\-]";
    return parts.some((part, i) => i % 2 && normalized(part) === username && !new RegExp(`${beside}\\.?$`, "u").test(parts[i - 1]) &&
      !new RegExp(`^\\.?${beside}`, "u").test(parts[i + 1])) ? [true] : [];
  }
  // "Enter your password for Example" on example.com names the website.
  function namesSite(name) {
    const word = name.split(/[^\p{L}\p{N}]+/u)[0];
    return word.length > 2 && location.hostname.replace(/[^a-z0-9]/g, "").includes(word);
  }
  function showsAccount({roots, allInputs, classify, visible, rendered}, expected) {
    const username = normalized(expected);
    if (!username) return false;
    const signs = [];
    for (const el of allInputs) {
      const role = classify(el, true);
      if (role !== "username" && (role || !accountInput(el))) continue;
      // An empty visible field asks for an account. An empty hidden one says nothing.
      if (visible(el, true) || normalized(el.value)) signs.push(normalized(el.value) === username);
    }
    const inputs = new Set(allInputs);
    for (const el of roots.flatMap(root => [...root.querySelectorAll("*")])) {
      if (inputs.has(el) || !rendered(el)) continue;
      for (const name of ["data-email", "data-identifier"]) {
        const value = normalized(el.getAttribute?.(name));
        if (value) signs.push(value === username);
      }
    }
    for (const doc of roots) {
      if (!doc.documentElement) continue;
      displayedLines(doc, rendered).forEach((_, i, lines) => signs.push(...lineSigns(lines, i, username)));
    }
    return signs.length > 0 && signs.every(Boolean);
  }

  function plan(selection, credential, options) {
    const {mode, targets, partial, detection} = selection;
    const {passwords, codeFields, classify, cardRole} = detection;
    if (mode === "card") return globalThis.__vaultCardPlan.plan(targets, credential, cardRole, partial);
    if (options.automaticPassword) {
      if (mode !== "login" || passwords.length !== 1 || passwords[0].value || codeFields.length) return {error: "The password form changed. Choose a login."};
      if (!showsAccount(detection, credential?.username)) return {error: "This page is for a different account. Choose a login."};
    }
    if (!credential || credential.mode !== mode) return {error: "Invalid fill response."};
    if (mode === "code" && (typeof credential.code !== "string" ||
      !Number.isFinite(credential.expiresAt) || credential.expiresAt <= Date.now() || (targets.length > 1 && targets.length !== credential.code.length))) {
      return {error: "The code expired or its fields changed. Click Vault again."};
    }
    // An automatic fill has confirmed the username field. Its text stays exactly as it is.
    const username = el => options.automaticPassword ? el.value : credential.username;
    const assignments = targets.map((el, i) => [el, mode === "code"
      ? (targets.length === 1 ? credential.code : credential.code[i])
      : classify(el) === "password" ? credential.password : username(el)]).filter(([, value]) => typeof value === "string");
    if (assignments.some(([el, value]) => keepsText(el, value, selection))) return {error: "The field already contains text. Clear it to choose another login."};
    if (!assignments.length) return {error: "This login does not contain the value this form needs."};
    const splitCode = mode === "code" && targets.length > 1 ? credential.code : undefined;
    return {assignments, splitCode};
  }

  return {inspect, plan, keepsText};
})();
