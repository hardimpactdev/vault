// Studio host page only. The iframe loads the shipping picker in card mode. The
// shipping detector decides which fields are card fields and which open the picker.
// The shipping fill (fields.js) needs a top-level HTTPS page; LoginDetectionTests
// cover it with real DOM fixtures. This page only shows the result of a pick.
const picker = document.getElementById('picker');
const form = document.getElementById('checkout');
const result = document.getElementById('result');
const {classify, cardRole} = globalThis.__vaultDetectFields('helpers');
const fields = [...form.querySelectorAll('input')];
const number = document.getElementById('number');
let anchor = number, height = 60, current = studioFixture.initial;

// Public card-network test numbers. In Vault, the app sends these only after a pick.
const cards = {
  'public-visa': {number: '4242424242424242', holder: 'Alex Demo', month: 9, year: 2028, code: '123'},
  'public-amex': {number: '378282246310005', holder: 'Alex Demo', month: 3, year: 2029, code: '1234'},
  'public-mastercard': {number: '5555555555554444', holder: 'Alex Demo', month: 11, year: 2027, code: '321'}
};

function position() {
  const box = anchor.getBoundingClientRect();
  const width = Math.min(Math.max(280, box.width), 420, innerWidth - 16);
  const top = box.bottom + height + 8 <= innerHeight ? box.bottom + 6 : Math.max(8, box.top - height - 6);
  Object.assign(picker.style, {left: `${Math.max(8, Math.min(box.left, innerWidth - width - 8))}px`, top: `${top}px`, width: `${width}px`, height: `${height}px`});
}
function send(message) { picker.contentWindow?.postMessage({studioResponse: message}, '*'); }
function show(field = anchor) {
  anchor = field; picker.style.display = 'block';
  if (!picker.getAttribute('src')) picker.src = '../ChromeExtension/picker.html#public-studio';
  else send(current);
  position();
}
function hide() { picker.style.display = 'none'; }
function fill(id) {
  const card = cards[id] ?? cards['public-visa'];
  const two = value => String(value).padStart(2, '0').slice(-2);
  const values = {
    'cc-number': card.number.replace(/(\d{4})(?=\d)/g, '$1 '),
    'cc-name': card.holder,
    'cc-exp': `${two(card.month)} / ${two(card.year)}`,
    'cc-csc': card.code
  };
  for (const field of fields) {
    const value = values[cardRole(field)];
    if (value === undefined) continue;
    field.value = value;
    field.dispatchEvent(new Event('input', {bubbles: true}));
  }
  result.textContent = 'Card filled from Vault. Review the payment, then pay.';
  hide();
}
addEventListener('message', event => {
  if (event.source !== picker.contentWindow) return;
  const message = event.data;
  if (message?.action === 'vault-picker-size') { height = message.height; position(); }
  if (message?.studioRequest) {
    if (message.studioRequest.action === 'select') fill(message.studioRequest.itemID);
    else studioHandlePicker(message.studioRequest, {emit: value => { current = value; send(value); }, close: hide, fill: () => {}});
  }
});
// The same rule as the shipping inline script: card inputs open the card picker.
for (const field of fields) {
  if (classify(field) === 'card') field.addEventListener('focus', () => show(field));
}
addEventListener('resize', position); addEventListener('scroll', position);
addEventListener('keydown', event => { if (event.key === 'Escape') hide(); });
document.addEventListener('pointerdown', event => { if (!fields.includes(event.target) && event.target !== picker) hide(); });
document.getElementById('reopen').addEventListener('click', () => { current = studioFixture.suggestions; show(number); });
form.addEventListener('submit', event => {
  event.preventDefault(); result.textContent = 'Demo payment submitted by you. Vault never submits a payment form.';
});
if (studioFixture.state === 'filled') fill('public-visa');
else { number.focus(); if (!picker.getAttribute('src')) show(number); }
