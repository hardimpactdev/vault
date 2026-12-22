# SSH agent signs for any same-user process while Vault is unlocked

- **Severity:** high
- **Category:** security
- **Location:** `Mac/MacSSHAgent.swift:132`

## What is wrong

The Rust bridge asks for approval on every signature and passes the requesting process name. The Swift side grants that approval whenever the vault is unlocked and the key id is in the current list. There is no prompt, and the process name is ignored.

The socket is `ssh-agent.sock` next to the app-group cache, mode `0600`. Any process running as the same user can connect. Forwarded sessions are rejected. Local processes are not.

A locked agent is worse than a silent one. `ssh-add -l` raises a `kind: "unlock"` request with no process name. If Touch ID is enabled, that request unlocks the whole vault, not only SSH keys. After that, signatures are automatic.

Each allowed signature also calls `MacVaultCoordinator.activity()`, which resets the idle lock timer. A local process can keep the vault unlocked by signing on a timer. With the "Only when I lock Vault" policy, the agent stays armed until sleep, screen lock, or a manual lock.

## Evidence

```swift
static func permitsSigning(_ request: NativeSSHAgent.Request, vault: VaultSession) -> Bool {
    guard request.kind == "sign", !request.forwarding, vault.isUnlocked,
          let id = request.cipher_id else { return false }
    return vault.sshKeys.contains { $0.id == id }
}
```

`Native/SSHAgent/src/lib.rs` already builds the approval request with `process` and `forwarding`. `MacSSHAgent.handle` answers it inside the same function that resets idle time.

## Impact

Malware, a script, or another app running as the user can use every loaded SSH private key during the unlock window. The user does not see which process asked, or which key was used. One accidental Touch ID prompt from `ssh-add` decrypts the rest of the vault as well.

## Suggestion

Show a confirmation for each signature with the process name and key name. Do not treat "vault is unlocked" as a signing grant. Do not let agent traffic refresh the idle timer. Keep the forwarding rejection.
