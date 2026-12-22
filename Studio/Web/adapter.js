// In-memory Chrome APIs for Studio. Never installed in a browser extension.
// studioFixture is provided by the Swift wrapper before this script.
function studioHandlePicker(message, effects) {
  const {emit, fill, close} = effects;
  switch (message.action) {
    case 'load': emit(studioFixture.initial); break;
    case 'unlock': emit(studioFixture.suggestions); break;
    case 'select': fill({username: 'demo@example.com', password: 'public-demo-password'}); close(); break;
    case 'generate':
      fill({password: 'Public-demo-generated-7!'});
      emit({status: 'password-filled'}); break;
    case 'prepare-save': emit({status: 'save-review', website: 'example.invalid', username: 'demo@example.com', canCreate: true}); break;
    case 'save': emit({status: 'saved'}); break;
    case 'close': close(); break;
  }
}
(() => {
  let enabled = studioFixture.state === 'enabled';
  let connected = studioFixture.state === 'connected';
  const notify = text => {
    let result = document.getElementById('studio-action-result');
    if (!result) { result = document.createElement('p'); result.id = 'studio-action-result'; result.setAttribute('role', 'status'); document.body.append(result); }
    result.textContent = text;
  };
  window.chrome = {
    permissions: {contains: async () => enabled, request: async () => { enabled = true; return true; }},
    action: {getTitle: async () => 'Vault Studio · public fixture'},
    tabs: {query: async () => [{id: 1}]},
    runtime: {
      getManifest: () => ({version: 'Studio'}),
      sendMessage: async request => { if (request.action === 'retry') notify('Demo fill requested. Focus a field in the Inline suggestions preview.'); return {}; },
      sendNativeMessage: async (_host, request) => {
        const ready = connected; connected = true;
        return {id: request.id, status: ready ? 'ready' : 'error', message: 'Public fixture: Mac connection unavailable. Try Check connection to simulate reconnecting.'};
      },
      connect: () => {
        const listeners = [], disconnects = [];
        const emit = message => listeners.forEach(callback => callback(message));
        addEventListener('message', event => {
          if (event.source !== parent) return;
          if (event.data?.studioResponse) emit(event.data.studioResponse);
          if (event.data?.studioDisconnect) disconnects.forEach(callback => callback());
        });
        return {
          postMessage: message => {
            if (window !== parent) parent.postMessage({studioRequest: message}, '*');
            else studioHandlePicker(message, {emit, fill: () => notify('Demo credential filled.'), close: () => notify('Demo picker closed.')});
          },
          onMessage: {addListener: callback => listeners.push(callback)},
          onDisconnect: {addListener: callback => disconnects.push(callback)}
        };
      }
    }
  };
  // window.close() is ignored for a bundled WKWebView. Keep visible feedback.
  window.close = () => notify('Demo panel closed. Use Reset to restore this preview.');
  addEventListener('DOMContentLoaded', () => {
    const poll = setInterval(() => {
      if (!document.body.innerText.includes(studioFixture.expectedText)) return;
      clearInterval(poll); window.webkit?.messageHandlers.studioReady.postMessage('ready');
    }, 50);
    setTimeout(() => clearInterval(poll), 10000);
  });
})();
