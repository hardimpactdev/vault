// WebAuthn transport only. All cryptography is performed by the native SDK.
(() => {
  if (window !== window.top || !isSecureContext || location.protocol !== "https:" || !navigator.credentials || window.__vaultPasskeys) return;
  window.__vaultPasskeys = true;
  const original = {create: navigator.credentials.create.bind(navigator.credentials), get: navigator.credentials.get.bind(navigator.credentials)};
  const pending = new Map();
  const encode = value => {
    const bytes = ArrayBuffer.isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength) : new Uint8Array(value);
    if (!bytes.length || bytes.length > 4096) throw new DOMException("Unsupported passkey buffer.", "NotSupportedError");
    return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  };
  const decode = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0)).buffer;
  const wire = options => {
    const key = options.publicKey;
    const result = {...key, challenge: encode(key.challenge)};
    if (key.user) result.user = {...key.user, id: encode(key.user.id)};
    for (const list of ["allowCredentials", "excludeCredentials"]) if (key[list]) result[list] = key[list].map(value => ({...value, id: encode(value.id)}));
    return JSON.stringify({publicKey: result});
  };
  function credential(value, creating) {
    const response = Object.create(creating ? AuthenticatorAttestationResponse.prototype : AuthenticatorAssertionResponse.prototype);
    for (const key of creating ? ["clientDataJSON", "attestationObject"] : ["clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
      Object.defineProperty(response, key, {value: value.response[key] == null ? null : decode(value.response[key]), enumerable: true});
    }
    if (creating) Object.defineProperties(response, {
      getTransports: {value: () => value.response.transports ?? ["internal"]},
      getAuthenticatorData: {value: () => decode(value.response.authenticatorData)},
      getPublicKey: {value: () => value.response.publicKey ? decode(value.response.publicKey) : null},
      getPublicKeyAlgorithm: {value: () => value.response.publicKeyAlgorithm}
    });
    const result = Object.create(PublicKeyCredential.prototype);
    for (const [key, item] of Object.entries({id: value.id, rawId: decode(value.rawId), type: "public-key", response,
      authenticatorAttachment: value.authenticatorAttachment ?? "platform"})) Object.defineProperty(result, key, {value: item, enumerable: true});
    Object.defineProperties(result, {getClientExtensionResults: {value: () => value.clientExtensionResults ?? {}},
      // Browser ponyfills (including GitHub's) replace this method with their serializer.
      toJSON: {value: () => value, writable: true, configurable: true}});
    return result;
  }
  addEventListener("message", event => {
    if (event.source !== window || event.origin !== location.origin || !["vault-passkey-response", "vault-passkey-ready"].includes(event.data?.channel)) return;
    const entry = pending.get(event.data.id); if (!entry) return;
    if (event.data.channel === "vault-passkey-ready") entry.ready();
    else entry.finish(event.data);
  });
  // Passkey autofill (conditional mediation) keeps Chrome's own request running.
  // Vault offers matching passkeys in its native panel; choosing one ends Chrome's request.
  function offer(options) {
    let json;
    try { json = wire(options); if (json.length > 12000) throw Error(); } catch { return original.get(options); }
    const id = crypto.randomUUID(), controller = new AbortController();
    const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
    return new Promise((resolve, reject) => {
      let done = false;
      const abort = () => { if (!done) { end(); reject(new DOMException("Passkey request cancelled.", "AbortError")); } };
      const end = () => { done = true; options.signal?.removeEventListener("abort", abort); pending.delete(id); window.postMessage({channel: "vault-passkey-withdraw", id}, location.origin); };
      options.signal?.addEventListener("abort", abort, {once: true});
      original.get({...options, signal}).then(value => { if (!done) { end(); resolve(value); } },
        error => { if (!done) { end(); reject(error); } });
      pending.set(id, {ready() {}, finish(message) {
        if (done || message.status !== "ok") return;
        let value;
        try { value = credential(JSON.parse(message.passkey), false); } catch { return; }
        end(); controller.abort(); resolve(value);
      }});
      window.postMessage({channel: "vault-passkey-offer", id, options: json}, location.origin);
    });
  }
  const unsupported = key => key.extensions && Object.keys(key.extensions).some(name => name !== "credProps");
  for (const method of ["create", "get"]) navigator.credentials[method] = function(options) {
    if (method === "get" && options?.publicKey && options.mediation === "conditional" && !unsupported(options.publicKey) &&
        !options.signal?.aborted) return offer(options);
    if (!options?.publicKey || ["conditional", "silent"].includes(options.mediation) || unsupported(options.publicKey)) return original[method](options);
    if (options.signal?.aborted) return Promise.reject(new DOMException("Passkey request cancelled.", "AbortError"));
    return new Promise((resolve, reject) => {
      let json;
      try { json = wire(options); if (json.length > 12000) throw Error(); }
      catch { original[method](options).then(resolve, reject); return; }
      const id = crypto.randomUUID();
      let claimed = false;
      const abort = () => { window.postMessage({channel: "vault-passkey-cancel", id}, location.origin); finish({status: "cancelled"}); };
      const bridgeTimer = setTimeout(() => { if (!claimed) finish({status: "fallback"}); }, 1500);
      const timer = setTimeout(abort, Math.min(120000, Math.max(1000, options.publicKey.timeout ?? 120000)));
      const finish = message => {
        if (!pending.delete(id)) return;
        clearTimeout(timer); clearTimeout(bridgeTimer); options.signal?.removeEventListener("abort", abort);
        if (message.status === "fallback") {
          window.postMessage({channel: "vault-passkey-cancel", id}, location.origin);
          original[method](options).then(resolve, reject);
        }
        else if (message.status === "ok") {
          try { resolve(credential(JSON.parse(message.passkey), method === "create")); }
          catch { reject(new DOMException("Invalid passkey response.", "NotAllowedError")); }
        } else reject(new DOMException("Passkey request cancelled or unavailable.", options.signal?.aborted ? "AbortError" : "NotAllowedError"));
      };
      pending.set(id, {finish, ready() {
        if (claimed) return;
        // Commit to Vault before allowing the isolated bridge to open native UI.
        // A delayed ready after timeout has no pending entry and cannot start it.
        claimed = true; clearTimeout(bridgeTimer);
        window.postMessage({channel: "vault-passkey-start", id}, location.origin);
      }}); options.signal?.addEventListener("abort", abort, {once: true});
      window.postMessage({channel: "vault-passkey-request", id, method, options: json}, location.origin);
    });
  };
})();
