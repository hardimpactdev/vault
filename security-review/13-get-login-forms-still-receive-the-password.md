# A same-origin GET form still receives the filled password

- **Severity:** low
- **Category:** security
- **Location:** `ChromeExtension/fields.js:76`

## What is wrong

`allowedAction` accepts any same-origin `https:` form action. It does not look at the method. `submissionPlan` refuses to auto-submit a GET login, and the tests expect `canSubmit: false`. The fill still writes the password into the field before that check.

## Impact

Auto-submit will not put the password on the URL. Pressing Enter, or a later `form.submit()`, will. The password then lands in the query string, history, and `Referer`. A script on that origin can already read the field. This still records the password on a normal site that used `method="get"` by mistake.

## Suggestion

Do not write a password when the effective form method is GET. Keep the existing auto-submit refusal.
