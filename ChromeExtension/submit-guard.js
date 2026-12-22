// A submit can run synchronously inside the first input handler or much later,
// after the page has replaced every node. Reuse the listeners across injections.
globalThis.__vaultSubmitGuard ??= (() => {
  const {formProperty, listen, safeSubmission} = globalThis.__vaultFormPolicy;
  const documents = new WeakMap();
  const plain = value => value.replace(/[\s\-\/.]/g, "");

  // A fixed-size Bloom filter keeps no plaintext copies and needs no expiry
  // or eviction, which would let an old copy escape on a later redraw. Matches
  // must be synchronous. A collision can only cancel an unsafe navigation.
  function valueFilter() {
    const bits = new Uint32Array(2048);
    const seeds = crypto.getRandomValues(new Uint32Array(4));
    function match(value, add) {
      for (let hash of seeds) {
        for (let i = 0; i < value.length; i++) hash = Math.imul(hash ^ value.charCodeAt(i), 16777619);
        const index = hash >>> 16, mask = 1 << (index & 31);
        if (add) bits[index >>> 5] |= mask;
        else if (!(bits[index >>> 5] & mask)) return false;
      }
      return true;
    }
    return {add: value => match(value, true), has: value => match(value, false)};
  }

  function protectedControl(guard, form, el) {
    const value = el.value;
    if (typeof value !== "string" || !value) return false;
    if (guard.values.has(value) || guard.cards?.has(plain(value))) return true;
    const sources = guard.digits.get(value);
    if (!sources) return false;
    // A single digit can also be a quantity or a search term. Protect the
    // original widget and OTP boxes, plus unlabelled copies after a redraw.
    const {codeBox, unrelatedField} = globalThis.__vaultDetectFields("helpers");
    if (guard.owners.has(form) || guard.owners.has(el) || codeBox(el)) return true;
    if (unrelatedField(el)) return false;
    return !sources.length || sources.some(source => {
      const box = source.deref();
      return !box?.isConnected || box.value !== value;
    });
  }

  function check(guard, event) {
    if (event.defaultPrevented) return;
    try {
      const form = event.target;
      if (safeSubmission(form, event.submitter)) return;
      // Cancel navigation only. Page submit handlers still need the values.
      for (const el of formProperty(form, "elements")) {
        if (protectedControl(guard, form, el)) return event.preventDefault();
      }
    } catch {
      event.preventDefault();
    }
  }

  function watch(el) {
    const doc = el.ownerDocument ?? document;
    let guard = documents.get(doc);
    if (!guard) {
      guard = {values: valueFilter(), digits: new Map(), owners: new WeakSet(), roots: new WeakSet()};
      guard.listener = event => check(guard, event);
      documents.set(doc, guard);
    }
    const root = el.getRootNode?.() ?? doc;
    // Submit does not cross a shadow boundary. Also guard the document in
    // case a framework remounts the controls outside the original shadow.
    const scopes = [doc.defaultView ?? window];
    if (root !== doc) scopes.push(root);
    for (const scope of scopes) {
      if (guard.roots.has(scope)) continue;
      // Capture even if the form stops propagation. Check again in bubble
      // in case a handler changed a previously safe POST.
      try {
        if (!listen(scope, "submit", guard.listener, true) || !listen(scope, "submit", guard.listener, false)) return null;
      } catch { return null; }
      guard.roots.add(scope);
    }
    return guard;
  }

  function remember(guard, el, {card, splitCode}) {
    const value = el.value;
    if (!value) return;
    if (splitCode) guard.values.add(splitCode); // Widgets may submit one hidden field.
    if (splitCode && /^\d$/.test(value)) {
      guard.owners.add(el);
      if (el.form) guard.owners.add(el.form);
      // At most eight boxes per code. After repeated remounts, treat a digit
      // as displaced permanently instead of retaining a history of weak refs.
      const sources = guard.digits.get(value);
      if (!sources) guard.digits.set(value, [new WeakRef(el)]);
      else if (sources.length && !sources.some(source => source.deref() === el)) {
        if (sources.length === 8) sources.length = 0;
        else sources.push(new WeakRef(el));
      }
    } else guard.values.add(value);
    if (card && /^\d+$/.test(plain(value))) {
      guard.cards ??= valueFilter();
      guard.cards.add(plain(value));
    }
  }

  function protect(assignments, options = {}) {
    for (const [el, value] of assignments) {
      const guard = watch(el);
      if (!guard) return false;
      // An earlier field's event can submit an already populated field.
      if (options.same ? options.same(el, value) : el.value === value) remember(guard, el, options);
    }
    return true;
  }

  return {watch, remember, protect};
})();
