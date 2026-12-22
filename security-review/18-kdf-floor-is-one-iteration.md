# Prelogin accepts a one-iteration KDF

- **Severity:** low
- **Category:** security
- **Location:** `Shared/VaultModels.swift:18`

## What is wrong

The only floor on PBKDF2 is `kdfIterations > 0`, with a ceiling of 10,000,000. Argon2id checks `memory > 0`, `parallelism > 0`, and `kdfIterations <= 20`. One iteration and one mebibyte of Argon2 memory are accepted.

The server in the URL the user typed chooses these parameters. The client then asks the SDK for the server-authorization hash and sends that hash to `identity/connect/token`. TLS validation is the system default. There is no pinning.

## Impact

A hostile or typo'd HTTPS server can return a trivial KDF, store the hash from a real master password, and crack it offline. This does not bypass certificate checks. It is a phishing-server problem. The ceilings do stop a prelogin memory bomb, and those ceilings should stay.

Argon2 memory is also capped at 256. Bitwarden's own range goes to 1024 MiB, so a legitimate vault that uses more than 256 MiB cannot sign in. That is the matching reliability bug.

## Suggestion

Reject PBKDF2 below Bitwarden's legacy floor (100,000 iterations is the usual client minimum) and Argon2id below 16 MiB and 2 iterations. Raise the Argon2 memory ceiling to the server's real maximum, or show a specific error when the account's memory setting is above what this device will run. Keep the current upper bounds that stop a hostile prelogin from allocating without limit.
