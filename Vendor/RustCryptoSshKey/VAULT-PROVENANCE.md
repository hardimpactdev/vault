# RustCrypto ssh-key dependency

This is crates.io `ssh-key` 0.6.7, the version pinned by Bitwarden's official
agent. The crate's MIT and Apache-2.0 license files are preserved.

Applied unchanged from RustCrypto/SSH commit
`3b41fd934ce2bed02a234845c28dbc14ff5a6e4a`:
https://github.com/RustCrypto/SSH/commit/3b41fd934ce2bed02a234845c28dbc14ff5a6e4a

The one-line `src/private/rsa.rs` correction uses RSA prime `q` for the second
prime, instead of incorrectly passing `p` twice. The exact source hunk is stored
in `Scripts/sdk-patches/ssh-rsa-upstream.patch`. Without it, the pinned upstream
agent panics when performing RSA SHA256 signing. No local crypto was designed.
The bridge's `[patch.crates-io]` selects this copy. OpenSSH verifies signatures
from Ed25519, RSA and ECDSA fixture keys in the bridge tests.
