chrome.tabs.query({active: true, currentWindow: true}).then(async ([tab]) => {
  if (tab) document.getElementById("message").textContent = await chrome.action.getTitle({tabId: tab.id});
});
document.getElementById("retry").addEventListener("click", () => {
  chrome.runtime.sendMessage({action: "retry"});
  window.close();
});

document.getElementById("version").textContent = `Vault ${chrome.runtime.getManifest().version}`;
document.getElementById("diagnostics").addEventListener("click", () => { chrome.runtime.openOptionsPage(); window.close(); });
