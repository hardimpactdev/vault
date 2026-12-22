# Automatic password fill does not compare an editable username

- **Severity:** low
- **Category:** security
- **Location:** `ChromeExtension/fields.js:117`

## What is wrong

After a username-only fill, the same document can receive the password without another click. The guard that tries to detect "this page is for a different account" only reads inputs that are read-only or disabled:

```javascript
const accountFields = allInputs.filter(el => (el.readOnly || el.disabled) && ...
```

An editable username, or a username that is not an `input`, is ignored. If `accountFields` is empty, the mismatch check does not run.

## Impact

The one-shot hint is still bound to the same document and origin, and it expires. Within that window, a script on the login page can show a different account in an editable field and still receive the password that belongs to the account the user picked.

## Suggestion

Compare every visible username or email value. If none is present, do not automatic-fill. Ask the user to pick the login again.
