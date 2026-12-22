// Choose one payment section and produce ordered writes. Never submit a payment.
globalThis.__vaultCardPlan = (() => {
  // In a provider frame: its one card group (a frame may hold only the expiry or the
  // security code, without a number). Beside a frame: the top page's card fields in
  // the form or section around that frame, unless that section has a number of its own.
  function frameTargets(detection, focused, inFrame, options) {
    const {nodeContains} = globalThis.__vaultDetectFields("helpers");
    const {queryAll} = globalThis.__vaultFormPolicy;
    const {cardFields, cardForms, cardRole} = detection;
    let targets, sectionFrames = null;
    if (inFrame) {
      targets = cardForms.length > 1 ? cardForms.find(group => group.includes(focused)) : cardForms[0] ?? cardFields;
      if (!targets) return {error: "Several card forms found. Fill this form manually."};
    } else {
      // The frame element the card picker is anchored to (inline.js, same isolated world).
      const element = typeof options.token === "string" ? globalThis.__vaultInline?.frameAnchor?.(options.token) : null;
      if (!element) return {error: "The payment form changed. Press the card field again."};
      let scope = element.closest?.("form") ?? element.closest?.("fieldset,[role=group]") ??
        element.closest?.("section,article,aside,dialog,[role=form],[role=region],[role=dialog]");
      for (let node = element.parentElement, depth = 0; !scope && node && depth < 6; node = node.parentElement, depth++) {
        if (cardFields.some(el => node.contains(el))) scope = node;
      }
      targets = scope ? cardFields.filter(el => nodeContains(scope, el)) : [];
      if (targets.some(el => cardRole(el) === "cc-number")) targets = [];
      // The frame elements of this section by name and address, so a page with several
      // card forms of one provider keeps them apart. Never a field value.
      const elements = scope ? queryAll(scope, "iframe,frame") : [element];
      if (!elements.includes(element)) elements.push(element);
      sectionFrames = elements.map(el => ({name: el.name ?? el.getAttribute?.("name") ?? "", src: el.src ?? ""}));
    }
    return {targets, sectionFrames};
  }

  // partial: one part of a checkout split over frames; the number may be elsewhere.
  function plan(targets, credential, cardRole, partial) {
    if (credential?.mode !== "card" || typeof credential.number !== "string" || !credential.number) return {error: "Invalid fill response."};
    const digits = value => String(value ?? "").replace(/\D/g, "");
    const number = digits(credential.number);
    // A month outside 1–12 is a broken entry: never write it.
    const monthValue = Number(digits(credential.expMonth));
    const month = monthValue >= 1 && monthValue <= 12 ? monthValue : null;
    let year = Number(digits(credential.expYear)) || null;
    if (year !== null && year < 100) year += 2000;
    const two = value => String(value).padStart(2, "0").slice(-2);
    const months = ["jan", "feb", "mar|maa|mär|mrt", "apr|avr", "may|mai|mei", "jun|jui?n", "jul|juil", "aug|aoû|aou", "sep", "oct|okt", "nov", "dec|dez|déc"];
    const brands = {amex: "amex|american express", mastercard: "mastercard|master card|^mc$", visa: "visa", discover: "discover",
      "diners club": "diners", jcb: "jcb", maestro: "maestro", unionpay: "unionpay|union pay|cup", rupay: "rupay", mir: "mir"};
    const brand = String(credential.brand ?? "").trim();
    const brandSource = Object.values(brands).find(pattern => new RegExp(pattern, "i").test(brand)) ?? brand.replace(/[^\w ]/g, "");
    const brandPattern = brand && brandSource ? new RegExp(brandSource, "i") : null;
    // Format hints come from the placeholder, aria-label or visible label ("Expiry (MM/YY)").
    const hint = el => `${el.placeholder ?? ""} ${el.getAttribute?.("aria-label") ?? ""} ${Array.from(el.labels ?? [], label => label.textContent).join(" ")}`;
    const holder = String(credential.cardholderName ?? "").trim().split(/\s+/).filter(Boolean);
    function expiry(el) {
      if (!month || !year) return null;
      const pattern = /\b(mm|MM)\s*([\/\-. ]?)\s*(yyyy|YYYY|jjjj|aaaa|yy|YY|jj|aa)\b/.exec(hint(el));
      const full = pattern ? pattern[3].length === 4 : false;
      const separator = pattern ? hint(el).slice(pattern.index + 2, pattern.index + pattern[0].length - pattern[3].length) : "/";
      // "MM / YY" with maxlength 5 takes "09/28": try the trimmed separator before none.
      for (const between of new Set([separator, separator.trim(), ""])) {
        const value = `${two(month)}${between}${full ? year : two(year)}`;
        if (!(el.maxLength > 0) || value.length <= el.maxLength) return value;
      }
      return null;
    }
    function wanted(el) {
      const role = cardRole(el);
      if (el.tagName === "SELECT") {
        const options = [...el.options].filter(option => !option.disabled);
        const text = option => `${option.value} ${option.textContent}`.trim().toLowerCase();
        let match;
        if (role === "cc-exp-month" && month) match = options.find(option => [option.value, option.textContent].some(value => Number(digits(value)) === month && digits(value).length <= 2)) ??
          options.find(option => new RegExp(`^(${months[month - 1]})`, "i").test(option.textContent.trim()));
        if (role === "cc-exp-year" && year) match = options.find(option => [option.value, option.textContent].some(value => [String(year), two(year)].includes(digits(value))));
        if (role === "cc-exp" && month && year) match = options.find(option => digits(option.value) === `${two(month)}${two(year)}` || digits(option.value) === `${two(month)}${year}`);
        if (role === "cc-type" && brandPattern) match = options.find(option => brandPattern.test(text(option)));
        return match ? match.value : null;
      }
      switch (role) {
        case "cc-number": return number;
        case "cc-name": return credential.cardholderName || null;
        // A one-word holder goes into the given name; the family name stays empty.
        case "cc-given-name": return holder.length > 1 ? holder.slice(0, -1).join(" ") : holder[0] ?? null;
        case "cc-family-name": return holder.length > 1 ? holder.at(-1) : null;
        case "cc-exp-month": return month ? (el.maxLength === 1 ? String(month) : two(month)) : null;
        case "cc-exp-year": return year ? (el.maxLength === 2 || /\b(yy|jj|aa)\b/i.test(hint(el)) && !/yyyy|jjjj|aaaa/i.test(hint(el)) ? two(year) : String(year)) : null;
        case "cc-exp": return expiry(el);
        case "cc-csc": return credential.securityCode || null;
        case "cc-type": return brand || null;
        default: return null;
      }
    }
    // Sites reformat card values as they are typed, so compare digits where they matter.
    const same = (el, value) => el.tagName === "SELECT" || ["cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc"].includes(cardRole(el))
      ? digits(el.value) === digits(value) && (el.tagName !== "SELECT" || el.value === value) : el.value === value;
    // Never write card data into a field the user cannot see: tiny (1px "sr-only"),
    // clipped away, or placed outside the page (left:-9999px). Such fields are
    // skipped; a hidden number field refuses the fill.
    const seen = el => {
      const box = el.getBoundingClientRect?.();
      if (!box) return true;
      if (box.width < 4 || box.height < 4) return false;
      const view = el.ownerDocument?.defaultView ?? globalThis, page = el.ownerDocument?.documentElement;
      const x = view.scrollX ?? 0, y = view.scrollY ?? 0;
      if (box.right + x <= 0 || box.bottom + y <= 0) return false;
      const width = Math.max(page?.scrollWidth ?? 0, view.innerWidth ?? 0), height = Math.max(page?.scrollHeight ?? 0, view.innerHeight ?? 0);
      if ((width && box.left + x >= width) || (height && box.top + y >= height)) return false;
      const css = (view.getComputedStyle ?? globalThis.getComputedStyle)?.(el);
      if (css && /^inset\(\s*50%|^rect\(\s*0(px)?[ ,]+0(px)?[ ,]+0(px)?[ ,]+0(px)?\s*\)/.test(`${css.clipPath ?? ""}${css.clip ?? ""}`.replace(/^none/, ""))) return false;
      return true;
    };
    if (targets.some(el => cardRole(el) === "cc-number" && !seen(el))) return {error: "The card number field is hidden. Fill this form manually."};
    targets = targets.filter(seen);
    const roles = targets.map(el => cardRole(el));
    if (roles.filter(role => role === "cc-number").length > 1) return {error: "This card form splits the number across fields. Fill it manually."};
    // Two security-code or expiry targets mean two cards or a split field: never guess.
    if (["cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"].some(kind => roles.filter(role => role === kind).length > 1)) {
      return {error: "This form has more than one security code or expiry field. Fill it manually."};
    }
    const assignments = targets.map(el => [el, wanted(el)]).filter(([, value]) => typeof value === "string" && value);
    if (assignments.some(([el, value]) => el.tagName !== "SELECT" && el.value && !same(el, value))) return {error: "The card fields already contain text. Clear them to choose another card."};
    if (!partial && !assignments.some(([el]) => cardRole(el) === "cc-number")) return {error: "This card does not contain the values this form needs."};
    return {assignments, same};
  }

  return {frameTargets, plan};
})();
