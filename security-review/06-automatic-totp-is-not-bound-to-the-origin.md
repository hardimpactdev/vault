# A recent password fill silently submits a verification code

- **Severity:** medium
- **Category:** security
- **Location:** `AutoFill/CredentialProviderViewController.swift:398`

## What is wrong

After a password fill, the extension stores only an item id and a timestamp (`Shared/RecentPasswordSelection.swift`). It does not store the origin. The hint lasts five minutes.

On the next one-time-code request, unlock submits that item's code with no row tap:

```swift
if unlocked, !attemptedAutomaticCode, let item = preferred {
    attemptedAutomaticCode = true
    fill(item)
}
```

`preferred` is the recent item if `DomainMatcher` matches. That matcher allows a shared registrable domain and either `http` or `https`. The Mac provider does the same in `MacAutoFill/CredentialProviderViewController.swift` when `code` is set.

`provideCredentialWithoutUserInteraction` correctly returns `userInteractionRequired`. The automatic submit happens after the user unlocks the sheet, not before.

## Impact

The user approves Face ID or Touch ID for "a code" and the extension completes the request before they can read the account row. A sibling host under the same registrable domain, or the `http` URL of an `https` login, is enough for a match when the saved item uses default base-domain matching.

## Suggestion

Always require a tap for the code. If a hint remains, bind it to the exact `https` origin of the password fill, and do not auto-submit related hosts.
