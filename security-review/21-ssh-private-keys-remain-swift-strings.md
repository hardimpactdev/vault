# Unlocked SSH private keys are ordinary Swift strings

- **Severity:** low
- **Category:** security
- **Location:** `Shared/VaultSSHKey.swift:6`

## What is wrong

`VaultSSHKey.privateKey` is a `String` held on `VaultSession` for the whole unlock. `lock()` drops the array (`sshKeys = []`). That releases the Swift objects. It does not wipe them.

`MacSSHAgent.replace` zeroizes the JSON buffer it just encoded, and the Rust side zeroizes the PEM after `SSHKeyData::from_private_key_pem`. The official agent then keeps its own encrypted memory store. The Swift copy is a second, plaintext copy for as long as the vault is unlocked, and an indeterminate copy after lock.

The project already says Swift allocations are not a promise of immediate zeroization. SSH private keys are the sharp case of that gap.

## Impact

A memory dump of an unlocked, or recently locked, Vault process can contain OpenSSH PEMs outside the agent keystore.

## Suggestion

Keep the PEM only for the handoff into `vault_ssh_replace`, in a buffer you can `resetBytes` on, and do not retain it on `VaultSession`. On lock, overwrite that buffer before releasing it.
