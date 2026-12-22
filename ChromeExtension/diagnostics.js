// Memory-only diagnostics for the options page. Entries hold an area and error text only:
// never field values, account names, credentials or full URLs (they are cut to their origin).
// Chrome keeps session storage in memory, for trusted extension contexts, until the browser quits.
const key = "vault-diagnostics";
const limit = 50;

export function redact(value) {
  const text = String(value?.message ?? value ?? "Unknown error");
  return text.replace(/\b(?:https?|chrome-extension|file):\/\/[^\s"'<>)]+/g, address => {
    try { const url = new URL(address); return url.protocol === "file:" ? "[file]" : url.origin; } catch { return "[url]"; }
  }).slice(0, 300);
}

export function diagnostics(storage, now = () => Date.now()) {
  let queue = Promise.resolve();
  return {
    record(area, error) {
      const entry = {time: now(), area: String(area).slice(0, 40), message: redact(error)};
      queue = queue.then(async () => {
        if (!storage) return;
        const entries = (await storage.get(key))?.[key] ?? [];
        await storage.set({[key]: [...entries, entry].slice(-limit)});
      }).catch(() => {});
      return queue;
    },
    async list() { return (await storage?.get(key))?.[key] ?? []; },
    async clear() { await storage?.remove(key); }
  };
}

// A page script or tab message that never answers must not hold Vault's request lock forever.
export function bounded(promise, ms, message) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })])
    .finally(() => clearTimeout(timer));
}
