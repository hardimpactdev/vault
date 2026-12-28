// The username typed and submitted on step 1 of a login, for step 2 in the same tab and
// exact origin. Session storage is memory-only and closed to content scripts. Kept apart
// from the account references in recent-account.js, which never hold a username.
const lifetime = 300000;
export function step1Usernames(storage) {
  const memory = new Map();
  const key = tab => `vault-step1-username:${tab}`;
  async function forget(tab) { memory.delete(tab); await storage?.remove(key(tab)); }
  return {
    // Another origin, or five minutes, ends step 1 for good.
    async get(tab, origin) {
      const value = memory.get(tab) ?? (await storage?.get(key(tab)))?.[key(tab)];
      if (!value) return null;
      const age = Date.now() - value.time;
      if (value.origin === origin && age >= 0 && age < lifetime) return value;
      await forget(tab); return null;
    },
    async set(tab, {origin, username}) {
      const value = {origin, username, time: Date.now()};
      memory.set(tab, value); await storage?.set({[key(tab)]: value});
      // Drops the text on time while the worker runs; get() decides in every case.
      const timer = setTimeout(() => { if (memory.get(tab) === value) forget(tab).catch(() => {}); }, lifetime);
      timer?.unref?.();
    },
    delete: forget
  };
}
