// Chrome session storage is memory-only and unavailable to content scripts by
// default. Store only a short-lived account reference, never credential values.
export function recentAccounts(storage, prefix = "vault-recent") {
  const memory = new Map();
  const key = tab => `${prefix}:${tab}`;
  return {
    async get(tab) {
      const value = memory.get(tab) ?? (await storage?.get(key(tab)))?.[key(tab)];
      if (!value || !Number.isFinite(value.time) || Date.now() - value.time >= 300000 || value.time > Date.now()) {
        memory.delete(tab); await storage?.remove(key(tab)); return null;
      }
      return value;
    },
    async set(tab, value) {
      const hint = {itemID: value.itemID, origin: value.origin, time: value.time};
      memory.set(tab, hint); await storage?.set({[key(tab)]: hint});
    },
    async delete(tab) { memory.delete(tab); await storage?.remove(key(tab)); }
  };
}
