// The username the user typed and submitted on a login's first step (security-review/70).
// Memory only: this map, and Chrome's session storage so that it survives worker suspension.
// Bound to one tab and one exact HTTPS origin. It ends five minutes after the submission.
const lifetime = 300000;
const prefix = "vault-step1:";

export function validStep1Username(value) {
  return typeof value === "string" && value !== "" && value === value.trim() && new TextEncoder().encode(value).length <= 256;
}

export function step1Expired(time) { return Date.now() - time >= lifetime; }

export function step1Usernames(storage, alarms) {
  const memory = new Map();
  const key = tab => `${prefix}${tab}`;
  async function remove(name) {
    memory.delete(name);
    await storage?.remove(name);
    await alarms?.clear(name);
  }
  alarms?.onAlarm.addListener(({name}) => { if (name.startsWith(prefix)) remove(name).catch(() => {}); });
  return {
    // Any other origin in this tab ends the entry, as expiry does.
    async get(tab, origin) {
      const name = key(tab), value = memory.get(name) ?? (await storage?.get(name))?.[name];
      if (!value) return null;
      if (value.origin === origin && value.time <= Date.now() && !step1Expired(value.time)) return value;
      await remove(name);
      return null;
    },
    async set(tab, {origin, username, time}) {
      const name = key(tab), value = {origin, username, time};
      memory.set(name, value);
      await storage?.set({[name]: value});
      await alarms?.create(name, {when: time + lifetime});
    },
    delete: tab => remove(key(tab))
  };
}
