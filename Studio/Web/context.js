// Studio host page only. The iframe loads the shipping picker, without changing
// its markup, CSS, trusted-click checks, or resize messages.
const picker = document.getElementById('picker');
const username = document.getElementById('username');
const password = document.getElementById('password');
const result = document.getElementById('result');
let anchor = username, height = 60, current = studioFixture.initial;
let reconnects = 0;
let disconnected = studioFixture.state === 'disconnected';
const website = studioFixture.state === 'save-new' ? 'example.invalid' : 'github.com';
document.querySelector('header').textContent = `${website} / login`;
function position() {
  const saving = current.status === 'save-review' || current.status === 'saved';
  const box = saving ? {left: innerWidth - 428, top: 12, bottom: 12, width: 360} : anchor.getBoundingClientRect();
  const width = Math.min(Math.max(280, box.width), 420, innerWidth - 16);
  const top = box.bottom + height + 8 <= innerHeight ? box.bottom + 6 : Math.max(8, box.top - height - 6);
  Object.assign(picker.style, {left: `${Math.max(8, Math.min(box.left, innerWidth - width - 8))}px`, top: `${top}px`, width: `${width}px`, height: `${height}px`});
}
function send(message) { picker.contentWindow?.postMessage({studioResponse: message}, '*'); }
function show(field = anchor, reconnect = false) {
  anchor = field; picker.style.display = 'block';
  if (!picker.getAttribute('src') || reconnect) picker.src = `../ChromeExtension/picker.html${reconnect ? '?reconnect=' + (++reconnects) : ''}#public-studio`;
  else if (disconnected) picker.contentWindow?.postMessage({studioDisconnect: true}, '*');
  else send(current);
  position();
}
function hide() { picker.style.display = 'none'; }
function handle(message) {
  const emit = value => { current = value; send(value); };
  studioHandlePicker(message, {
    emit, close: hide,
    fill: (values) => {
      if (values.username) username.value = values.username;
      if (values.password) password.value = values.password;
      result.textContent = values.username ? 'Demo login filled.' : 'Generated password filled. Submit the form to try saving.';
    }
  });
}
addEventListener('message', event => {
  if (event.source !== picker.contentWindow) return;
  const message = event.data;
  if (message?.action === 'vault-picker-size') { height = message.height; position(); }
  if (message?.action === 'vault-picker-retry') {
    disconnected = false; current = studioFixture.suggestions; show(anchor, true);
  }
  if (message?.studioRequest) {
    if (message.studioRequest.action === 'load' && disconnected) {
      setTimeout(() => picker.contentWindow.postMessage({studioDisconnect: true}, '*'), 40);
    } else if (message.studioRequest.action === 'load') send(current);
    else handle(message.studioRequest);
  }
});
for (const field of [username, password]) field.addEventListener('focus', () => show(field));
addEventListener('resize', position); addEventListener('scroll', position);
addEventListener('keydown', event => { if (event.key === 'Escape') hide(); });
document.addEventListener('pointerdown', event => { if (![username,password,picker].includes(event.target)) hide(); });
document.getElementById('reopen').addEventListener('click', () => { current = studioFixture.suggestions; show(); });
document.getElementById('login').addEventListener('submit', event => {
  event.preventDefault(); result.textContent = 'Demo form submitted. Confirm saving in Vault.';
  current = {status: 'save-review', website, username: username.value, canCreate: true};
  show(password);
});
// Initial focus shows the selected catalog scenario without a synthetic click.
username.focus(); if (!picker.getAttribute('src')) show(username);
