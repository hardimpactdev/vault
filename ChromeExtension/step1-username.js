// The username typed and submitted on step 1 of a login, for step 2 in the same tab and
// exact origin. Session storage is memory-only and closed to content scripts. Kept apart
// from the account references in recent-account.js, which never hold a username.
const lifetime = 300000, prefix = "vault-step1-username:";
export function step1Usernames(storage, alarms) {
  const memory = new Map();
  const key = tab => prefix + tab;
  const read = async tab => memory.get(tab) ?? (await storage?.get(key(tab)))?.[key(tab)];
  const expired = value => { const age = Date.now() - value.time; return !(age >= 0 && age < lifetime); };
  async function forget(tab) {
    memory.delete(tab);
    await storage?.remove(key(tab)); await alarms?.clear(key(tab));
  }
  return {
    // Another origin, or five minutes, ends step 1 for good.
    async get(tab, origin) {
      const value = await read(tab);
      if (!value) return null;
      if (value.origin === origin && !expired(value)) return value;
      await forget(tab); return null;
    },
    async set(tab, {origin, username}) {
      const value = {origin, username, time: Date.now()};
      memory.set(tab, value);
      // An alarm wakes a worker that Chrome has stopped; a timer would be gone with it. A newer
      // username for the tab replaces its alarm. Set first, so the text never lacks one.
      await alarms?.create(key(tab), {when: value.time + lifetime});
      await storage?.set({[key(tab)]: value});
    },
    delete: forget,
    // The tab an alarm belongs to, or null for any other alarm.
    alarmTab: name => name?.startsWith(prefix) ? Number(name.slice(prefix.length)) : null,
    // Only an expired username goes. An early or late alarm leaves a newer one and its alarm.
    async expire(tab) {
      const value = await read(tab);
      if (value && expired(value)) await forget(tab);
      else if (value) await alarms?.create(key(tab), {when: value.time + lifetime});
    }
  };
}
