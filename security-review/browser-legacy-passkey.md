# Browser passkeys on legacy logins

The browser registration path skipped the supported legacy login upgrade used by
native registration. The SDK then introduced an entry key during registration,
which the payload preservation guard correctly rejected. The public browser
regression reproduces the reported encryption-key error on the previous code.

Both paths now call `PasskeyRegistration.preparedTarget` before creating the
credential. It validates the target, retains keyed records unchanged, and uses
`LoginDraft.upgradeLegacy` for supported unkeyed records. That existing official-SDK
upgrade verifies preserved plaintext in memory and rejects unknown populated data,
attachments, and legacy passkeys that cannot safely cross a key change. No custom
cryptography, new persistence, or relaxed preservation check is introduced.

The browser regression uses the real SDK web registration path and mocked server
persistence. It verifies one update, saved login fields/history/folder, a web response,
and a usable signing credential. Existing keyed append, exclusion, write recovery,
lock and unsupported legacy tests remain required. No real account data is used;
physical website registration remains separate from fixture evidence.
