# The Mac AutoFill extension is signed without the hardened runtime

- **Severity:** low
- **Category:** security
- **Location:** `project.yml:161`, built `Vault.app/Contents/PlugIns/VaultMacAutoFill.appex`

## What is wrong

Only the VaultMac Release configuration turns on the hardened runtime and refuses the injected base entitlement:

```yaml
configs:
  Release:
    CODE_SIGN_INJECT_BASE_ENTITLEMENTS: NO
    ENABLE_HARDENED_RUNTIME: YES
```

`VaultMacAutoFill` has neither setting. Debug and Release of the extension therefore take Xcode's default. The iOS targets omit the same two settings. I did not inspect an iOS binary.

A `Vault.app` signed on 11 Oct 2026 with Apple Development matches that split:

- `Contents/MacOS/Vault`: `flags=0x10000(runtime)`. Entitlements are sandbox, `network.client`, `files.user-selected.read-only`, `group.com.nckrtl.locker`, the credential-provider entitlement, and the two keychain groups. No `get-task-allow`.
- `Contents/PlugIns/VaultMacAutoFill.appex`: `flags=0x0(none)`. Entitlements add `com.apple.security.get-task-allow` = true, plus sandbox, `network.client`, the app group, and the shared keychain group.
- `Contents/Frameworks/libvault_ssh_bridge.dylib`: `flags=0x10000(runtime)`. No entitlement plist.

No entitlement file in the repo contains `com.apple.security.temporary-exception` or `get-task-allow`. The debugger entitlement is injected at sign time for the development identity.

## Impact

A same-user debugger can attach to the AutoFill process and read its memory while a password or passkey fill has the vault decrypted. The main app opted out of that. The extension is the process that syncs and decrypts for system fill. A later Developer ID signature would still lack the hardened runtime, because the target never enables it. `get-task-allow` itself is a development-signing injection, not a Release entitlement in the plist.

## Suggestion

Set `ENABLE_HARDENED_RUNTIME` and `CODE_SIGN_INJECT_BASE_ENTITLEMENTS = NO` on `VaultMacAutoFill` Release, the same as VaultMac. Confirm the appex `CodeDirectory` flag is `runtime` and that `get-task-allow` is absent before shipping that build.
