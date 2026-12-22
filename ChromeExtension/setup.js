let connection = "Not checked";
async function check() {
  const status = document.getElementById("status");
  const button = document.getElementById("check");
  status.textContent = "Checking the Mac connection…";
  button.disabled = true;
  const id = crypto.randomUUID();
  try {
    const result = await chrome.runtime.sendNativeMessage("com.nckrtl.vault", {
      version: 1, id, url: "https://example.invalid/", mode: "ping", recentItemID: null, choose: false
    });
    status.textContent = result?.id === id && result?.status === "ready"
      ? "Connected to Vault on this Mac. No vault data was accessed by this check."
      : result?.message || "The connection returned an unexpected response. Reinstall the Mac bridge.";
  } catch (error) {
    status.textContent = `Could not connect to Vault: ${error?.message || "Native host unavailable"}. Install the Mac bridge with Scripts/install-chrome-bridge.py, then check again. Chrome does not need to restart.`;
  } finally { button.disabled = false; connection = status.textContent; }
}
document.getElementById("check").addEventListener("click", check);
check();

async function permissionState() {
  const enabled = await chrome.permissions.contains({origins: ["https://*/*"]});
  document.getElementById("enable").disabled = enabled;
  document.getElementById("permission").textContent = enabled ? "Inline suggestions enabled. Return to your login page and focus the username or password field." : "Chrome will ask to let Vault access HTTPS pages. Account suggestions stay inside Vault; only a selected credential is filled.";
}
document.getElementById("enable").addEventListener("click", async () => {
  const granted = await chrome.permissions.request({origins: ["https://*/*"]});
  if (granted) await chrome.runtime.sendMessage({action: "configure-inline"});
  await permissionState();
});
permissionState();

// Read-only view of the worker's memory-only error log. Copy is an explicit click.
const diagnosticsKey = "vault-diagnostics";
async function diagnosticEntries() { return (await chrome.storage.session.get(diagnosticsKey))[diagnosticsKey] ?? []; }
async function showDiagnostics() {
  const entries = await diagnosticEntries();
  const list = document.getElementById("diagnostics");
  list.replaceChildren(...entries.slice().reverse().map(entry => {
    const item = document.createElement("li"), time = document.createElement("time");
    time.dateTime = new Date(entry.time).toISOString();
    time.textContent = new Date(entry.time).toLocaleTimeString();
    item.append(time, `${entry.area}: ${entry.message}`);
    return item;
  }));
  document.getElementById("diagnostics-empty").hidden = entries.length > 0;
}
document.getElementById("copy").addEventListener("click", async () => {
  const entries = await diagnosticEntries();
  const text = [`Vault for Chrome ${chrome.runtime.getManifest().version}`, `Chrome ${navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] ?? "unknown"}`,
    `Connection: ${connection}`, `Website access: ${await chrome.permissions.contains({origins: ["https://*/*"]}) ? "enabled" : "off"}`, "",
    ...entries.map(entry => `${new Date(entry.time).toISOString()} ${entry.area}: ${entry.message}`)].join("\n");
  await navigator.clipboard.writeText(text);
  document.getElementById("copied").textContent = "Copied.";
});
document.getElementById("clear").addEventListener("click", async () => {
  await chrome.storage.session.remove(diagnosticsKey);
  document.getElementById("copied").textContent = "";
  showDiagnostics();
});
chrome.storage.session.onChanged?.addListener(changes => { if (diagnosticsKey in changes) showDiagnostics(); });
showDiagnostics();
