# Recognized SSH agent forwarding — build 119

Forwarding from a Mac to a remote server worked, but a GitHub clone run on that server was denied by Vault's forwarding guard. This slice starts from merged crash fix f0dacea.
It uses the same upstream Rust agent and native request approval. No deploy-key,
VPS configuration, destination-constraint system or custom cryptography is added.

## Permission boundary

(Superseded by [67](67-ssh-grace.md) for verified clients.) Each local or forwarded signature requires separate approval. An unlock can
start a guarded session and expose eligible public keys. It grants no signing
access. Missing or restricted keys are refused before approval. Deadlines,
cancellation, lock, sleep and session checks still apply.

**Classification depends on cooperating OpenSSH session-bind metadata.** A client
or tunnel that omits binding can appear local. It still needs explicit approval
for every signature.

Forwarded prompts identify the local peer when its signature can be verified
and label a readable local sshDestination as First hop. They never use local command ancestry as the remote
command. The final remote command and destination are unavailable; the prompt
says so and limits approval to this request. Guessed local attribution is labeled
unverified. It never identifies a remote party or grants authorization by itself.
Settings and README explain the policy and this protocol boundary.

The supplied session binding proves a host key signed the supplied session ID.
This upstream snapshot does **not** compare the authentication payload's session
ID to that binding. host_fingerprint therefore is not authentication/authorization
of the final destination. No remote authorization cache or hostname allowlist is
introduced. All cryptographic signing/verification uses existing upstream APIs.

## Native protocol compatibility and failure handling

The vendor previously rejected ECDSA binds, treated an absent forwarding byte as
false, accepted noncanonical boolean values and ignored trailing signature/bind
bytes. A failed bind could then leave the connection appearing direct.

The parser now requires exactly one 0/1 forwarding byte, nonempty session ID,
fully consumed SSH signature fields and a matching Ed25519 signature algorithm.
Host-key parsing already consumes its full encoding. ECDSA uses the existing
ssh_key Signature and signature::Verifier, including curve/encoding checks.
Existing Ed25519 and RSA SHA-2 verification stays in the upstream implementations;
RSA SHA-1 remains refused. No first-party cryptographic primitive is added.
A failed bind latches invalid on the connection; subsequent sign/list dispatch
fails before authorization or keystore access, even after a later valid bind.
A valid forwarding=true bind remains sticky across later false binds.
The exact follow-up patch and provenance are in the vendor README and
Scripts/sdk-patches/ssh-agent-forwarding.patch.

## Proof and limits

The Rust suite covers valid Ed25519, RSA SHA256/SHA512 and ECDSA P256/P384/P521,
tampering, wrong algorithms, malformed/truncated/trailing fields and boolean,
empty session IDs, forwarding latch and denial before authorization after failure.
It tests the actual vendor dispatch, not a Swift-only forwarding flag. The copied
vendor test workspace permits normal Cargo dependency resolution, with an explicit
VAULT_CARGO_OFFLINE=1 option. The archived vendor lock stays unchanged. Production
bridge builds/tests keep Native/SSHAgent/Cargo.lock and --locked.

Scripts/test-ssh-forwarding.py runs **two real nonroot loopback sshd instances**,
both with disposable ECDSA host keys and private configs/authorized-key files.
A separate disposable Ed25519 file key logs into the first hop. That connection
forwards the actual Vault bridge socket; the second SSH uses only a disposable
agent-held key to clone a fixture bare Git repository. Successful clone, repeated
clone with a new sign request, denial, lock during pending signing and locked
forwarded unlock followed by a separate signing approval are asserted. Native
queue events name the local forwarding ssh PID/process and forwarding=true.
Strict known-host files are private to the fixture. No system config, real
account/server, user authorized_keys or real vault data is used. Only owned
listeners/descendants/sockets/keys are cleaned. Test private keys do not enter the
release bundle. Early failed fixtures and their logs remain separate from proof.

Packaging records the source revision and the release bridge fingerprint, and compares unsigned copies of the tested and packaged native libraries so code equality is separate from their signatures. No original library is edited.

Swift tests exercise the real MacSSHAgent handler and SDK session: preapproved
local apps still prompt, repeated forwarded signatures do not cache grants,
forwarded unlock does not seed a grant, a later local request asks independently,
invalid/missing keys are denied, and lock/expiry reject late success. Native
requester tests distinguish first-hop/local ancestry and unverified attribution.
Public native light/dark fixtures cover forwarded unlock, sign, password and
unknown attribution, plus settings; captures were inspected. Static fingerprints
prove layout only. The VM cannot prove physical Touch ID or live VPS/GitHub
acceptance. iOS UI is unchanged; iOS screenshots were not retaken.

The full Scripts/build-release.sh mac gate includes Rust/bridge tests and the
real OpenSSH consumer, alongside signed Mac, owned phone/tablet simulator,
extension and App Group tests. The known Apple suggestion-store
simulator XPC exclusion makes no physical AutoFill claim.
