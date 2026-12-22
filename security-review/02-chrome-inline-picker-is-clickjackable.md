# The inline Chrome picker lives in the page DOM and can be clickjacked

- **Severity:** high
- **Category:** security
- **Location:** `ChromeExtension/inline.js:76`

## What is wrong

After the user grants `https://*/*`, `inline.js` inserts the suggestion iframe into the page document:

```javascript
frame.src = chrome.runtime.getURL(`picker.html#${token}`);
document.documentElement.append(frame);
```

`picker.html` and `picker.js` are also web-accessible to every `https://*/*` page (`ChromeExtension/manifest.json`). The isolated world and the page share the iframe element. The page can read `frame.src` (the session token) and can change the iframe's style. `position()` rewrites `left`, `top`, `width`, and `height`. It does not lock opacity, `pointer-events`, or the stacking order.

`picker.js` accepts a row click when `event.isTrusted` is true. A click that passes through a transparent iframe is still trusted. The service worker then fills the password or code for that row.

## Impact

A malicious or XSS-compromised HTTPS page can hide the picker, stretch it over a button the user expects to press, and turn that click into a Vault fill. The password is written into the page's login field. The token in the iframe URL is not enough by itself to open a second port (`background.js` checks the extension origin), but the click path does not need a second port.

## Suggestion

Host the iframe inside a closed shadow root that the page cannot restyle. Re-apply a fixed style, including `opacity`, from the content script on a short interval, and refuse to fill if the iframe is not fully visible in the top document. Do not put the session token in an attribute the page can read.
