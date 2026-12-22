const api = globalThis.browser ?? globalThis.chrome;
document.getElementById("check").addEventListener("click", async event => {
  if (!event.isTrusted) return;
  const status = document.getElementById("status");
  status.textContent = "Checking…";
  try {
    const result = await api.runtime.sendMessage({action: "check"});
    status.textContent = result?.status === "ready" ? "Connected to Vault. No vault data was accessed." : "Could not connect. Open Vault and try again.";
  } catch { status.textContent = "Could not connect. Open Vault and try again."; }
});
