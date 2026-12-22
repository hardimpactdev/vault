const state = document.getElementById("state");
const enable = document.getElementById("enable");
async function refresh() {
  const enabled = await chrome.permissions.contains({origins: ["https://*/*"]});
  enable.hidden = enabled;
  state.textContent = enabled
    ? "Suggestions are enabled. Close this panel and focus the username or password field."
    : "Show saved logins below username and password fields. Chrome needs your permission for Vault to recognise forms on HTTPS websites.";
}
enable.addEventListener("click", async () => {
  const granted = await chrome.permissions.request({origins: ["https://*/*"]});
  if (granted) {
    const result = await chrome.runtime.sendMessage({action: "configure-inline"});
    if (result?.error) {state.textContent = result.error; return;}
  }
  await refresh();
});
document.getElementById("fill").addEventListener("click", () => {
  chrome.runtime.sendMessage({action: "retry"}); window.close();
});
document.getElementById("version").textContent = `Vault ${chrome.runtime.getManifest().version}`;
refresh();
