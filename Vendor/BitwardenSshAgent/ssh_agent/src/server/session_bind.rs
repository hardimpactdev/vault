//! `session-bind@openssh.com` extension — wire verification.

use rsa::{BigUint, Pkcs1v15Sign};
use sha2::Digest as _;
use signature::Verifier as _;
use ssh_key::{public::KeyData, Algorithm, HashAlg, Signature};
use tracing::{info, warn};

use super::protocol::{read_ssh_string, RSA_SHA2_256, RSA_SHA2_512};

/// Session-Bind state for one connection.
#[derive(Debug, Default)]
pub(super) struct SessionBindState {
    pub is_forwarding: bool,
    /// A failed bind permanently denies signing on this connection.
    pub invalid: bool,
    pub host_fingerprint: String,
}

impl SessionBindState {
    /// Parses and verifies a `session-bind@openssh.com` extension payload
    ///
    /// Returns `true` on success, `false` on any parse or verification failure — on failure
    /// binding metadata is unchanged and signing is permanently denied.
    pub(super) fn parse_and_verify(&mut self, payload: &[u8]) -> bool {
        let verified = self.try_update(payload).is_some();
        if !verified { self.invalid = true; }
        verified
    }

    fn try_update(&mut self, payload: &[u8]) -> Option<()> {
        let (hostkey_bytes, rest) = read_ssh_string(payload)?;
        let (session_id, rest) = read_ssh_string(rest)?;
        let (sig_outer, rest) = read_ssh_string(rest)?;
        let is_forwarding = match rest { [0] => false, [1] => true, _ => return None };
        if session_id.is_empty() { return None; }

        // sig_outer = [string alg_name][string raw_sig_bytes]
        let (alg_bytes, sig_inner) = read_ssh_string(sig_outer)?;
        let (raw_sig, trailing) = read_ssh_string(sig_inner)?;
        if !trailing.is_empty() { return None; }
        let alg = std::str::from_utf8(alg_bytes).ok()?;

        let pub_key = ssh_key::PublicKey::from_bytes(hostkey_bytes).ok()?;
        let verified = match pub_key.key_data() {
            KeyData::Ed25519(key) => {
                if alg != "ssh-ed25519" { return None; }
                let sig = Signature::new(Algorithm::Ed25519, raw_sig.to_vec()).ok()?;
                key.verify(session_id, &sig).is_ok()
            }
            KeyData::Rsa(key) => verify_rsa(key, alg, session_id, raw_sig),
            KeyData::Ecdsa(key) => {
                let sig = Signature::new(alg.parse().ok()?, raw_sig.to_vec()).ok()?;
                key.verify(session_id, &sig).is_ok()
            }
            _ => {
                warn!("session-bind received unknown host key type");
                false
            }
        };

        if !verified {
            warn!("session-bind failed verification");
            return None;
        }

        info!(
            fingerprint = %pub_key.fingerprint(HashAlg::Sha256),
            is_forwarding,
            "verified"
        );

        // subsequent session bind extensions can't unset is_forwarding
        if is_forwarding {
            self.is_forwarding = true;
        }
        self.host_fingerprint = pub_key.fingerprint(HashAlg::Sha256).to_string();
        Some(())
    }
}

fn verify_rsa(
    key: &ssh_key::public::RsaPublicKey,
    alg: &str,
    session_id: &[u8],
    sig: &[u8],
) -> bool {
    let Some(n) = key.n.as_positive_bytes().map(BigUint::from_bytes_be) else {
        return false;
    };
    let Some(e) = key.e.as_positive_bytes().map(BigUint::from_bytes_be) else {
        return false;
    };
    let Ok(verifying_key) = rsa::RsaPublicKey::new(n, e) else {
        return false;
    };

    match alg {
        RSA_SHA2_256 => {
            let digest = sha2::Sha256::digest(session_id);
            verifying_key
                .verify(Pkcs1v15Sign::new::<sha2::Sha256>(), digest.as_slice(), sig)
                .is_ok()
        }
        RSA_SHA2_512 => {
            let digest = sha2::Sha512::digest(session_id);
            verifying_key
                .verify(Pkcs1v15Sign::new::<sha2::Sha512>(), digest.as_slice(), sig)
                .is_ok()
        }
        _ => {
            warn!(alg, "session-bind RSA received unsupported algorithm");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use signature::Signer as _;
    use ssh_key::{
        private::{Ed25519Keypair, KeypairData, RsaKeypair},
        rand_core::OsRng,
    };

    use super::SessionBindState;
    use crate::server::test_common::{
        make_session_bind_payload_ed25519, make_session_bind_payload_rsa, write_ssh_string,
    };

    fn apply(payload: &[u8]) -> Option<SessionBindState> {
        let mut state = SessionBindState::default();
        if state.parse_and_verify(payload) {
            Some(state)
        } else {
            None
        }
    }

    fn payload_for(key: &ssh_key::PrivateKey, session: &[u8], signature_tail: &[u8]) -> Vec<u8> {
        let sig: ssh_key::Signature = key.try_sign(session).unwrap();
        let mut signature = Vec::new();
        write_ssh_string(&mut signature, sig.algorithm().to_string().as_bytes());
        write_ssh_string(&mut signature, sig.as_bytes());
        signature.extend_from_slice(signature_tail);
        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &key.public_key().to_bytes().unwrap());
        write_ssh_string(&mut payload, session);
        write_ssh_string(&mut payload, &signature);
        payload.push(1);
        payload
    }

    #[test]
    fn ecdsa_curves_verify_and_reject_tampering_and_malformed_fields() {
        use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
        for curve in [EcdsaCurve::NistP256, EcdsaCurve::NistP384, EcdsaCurve::NistP521] {
            let key = PrivateKey::random(&mut OsRng, Algorithm::Ecdsa { curve }).unwrap();
            let valid = payload_for(&key, &[0x42;32], &[]);
            assert!(apply(&valid).unwrap().is_forwarding);
            let mut tampered = valid.clone(); let n=tampered.len(); tampered[n-2] ^= 1;
            assert!(apply(&tampered).is_none());
            for mut malformed in [payload_for(&key, &[0x42;32], &[0]), payload_for(&key, &[], &[])] {
                assert!(apply(&malformed).is_none());
                malformed.push(0); assert!(apply(&malformed).is_none());
            }
            let mut trailing = valid.clone(); trailing.push(0); assert!(apply(&trailing).is_none());
            for n in 0..valid.len() { assert!(apply(&valid[..n]).is_none()); }
        }
    }

    #[test]
    fn wrong_ed25519_algorithm_and_signature_trailing_data_are_rejected() {
        let key = ssh_key::PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        let valid = payload_for(&key, &[0x42;32], &[]);
        let mut wrong = valid.clone();
        let at = wrong.windows(11).position(|s| s == b"ssh-ed25519").unwrap();
        // Change the signature algorithm, not the host key's algorithm.
        let at = wrong[at+11..].windows(11).position(|s| s == b"ssh-ed25519").unwrap()+at+11;
        wrong[at] = b'x'; assert!(apply(&wrong).is_none());
        assert!(apply(&payload_for(&key, &[0x42;32], &[0])).is_none());
        let mut state = SessionBindState::default();
        assert!(!state.parse_and_verify(&wrong)); assert!(state.invalid);
        assert!(state.parse_and_verify(&valid));
        assert!(state.invalid, "A later valid bind cannot rehabilitate a failed connection");
    }

    #[test]
    fn strict_fields_and_tampering_are_rejected_for_ed25519_rsa_and_ecdsa() {
        use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
        for algorithm in [Algorithm::Ed25519, Algorithm::Rsa { hash: None },
            Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }] {
            let key = if matches!(algorithm, Algorithm::Rsa { .. }) {
                PrivateKey::new(KeypairData::Rsa(RsaKeypair::random(&mut OsRng, 2048).unwrap()), "").unwrap()
            } else { PrivateKey::random(&mut OsRng, algorithm).unwrap() };
            let valid = payload_for(&key, &[0x42;32], &[]);
            assert!(apply(&valid).is_some());
            let mut bad_signature = valid.clone(); let n = bad_signature.len(); bad_signature[n-2] ^= 1;
            let mut bad_session = valid.clone();
            let host_len = u32::from_be_bytes(valid[..4].try_into().unwrap()) as usize;
            bad_session[4+host_len+4] ^= 1;
            let mut missing_boolean = valid.clone(); missing_boolean.pop();
            let mut bad_boolean = valid.clone(); *bad_boolean.last_mut().unwrap() = 255;
            let mut trailing = valid.clone(); trailing.push(0);
            for malformed in [bad_signature, bad_session, missing_boolean, bad_boolean, trailing,
                payload_for(&key, &[0x42;32], &[0]), payload_for(&key, &[], &[])] {
                let mut state = SessionBindState::default();
                assert!(!state.parse_and_verify(&malformed)); assert!(state.invalid);
                assert!(state.parse_and_verify(&valid));
                assert!(state.invalid, "A failed connection must never become direct/approved again");
            }
        }
    }

    #[test]
    fn valid_ed25519_not_forwarding_returns_true() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        let state = apply(&payload).unwrap();
        assert!(!state.is_forwarding);
    }

    #[test]
    fn valid_ed25519_forwarding_returns_true_and_sets_flag() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], true);
        let state = apply(&payload).unwrap();
        assert!(state.is_forwarding);
    }

    #[test]
    fn valid_rsa_sha256_returns_true() {
        let keypair = RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let payload = make_session_bind_payload_rsa(&keypair, "rsa-sha2-256", &[0x42u8; 32], false);
        let state = apply(&payload).unwrap();
        assert!(!state.is_forwarding);
    }

    #[test]
    fn valid_rsa_sha512_returns_true() {
        let keypair = RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let payload = make_session_bind_payload_rsa(&keypair, "rsa-sha2-512", &[0x42u8; 32], false);
        let state = apply(&payload).unwrap();
        assert!(!state.is_forwarding);
    }

    #[test]
    fn tampered_signature_bytes_returns_false() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let mut payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        let n = payload.len();
        payload[n - 2] ^= 0xFF;
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn wrong_key_in_hostkey_returns_false() {
        let keypair_a = Ed25519Keypair::random(&mut OsRng);
        let keypair_b = Ed25519Keypair::random(&mut OsRng);

        let session_id = [0x42u8; 32];
        let private_a =
            ssh_key::PrivateKey::new(KeypairData::Ed25519(keypair_a.clone()), "").unwrap();
        let hostkey_bytes = private_a.public_key().to_bytes().unwrap();
        let sig: ssh_key::Signature = keypair_b.sign(&session_id);

        let mut sig_outer = Vec::new();
        write_ssh_string(&mut sig_outer, sig.algorithm().to_string().as_bytes());
        write_ssh_string(&mut sig_outer, sig.as_bytes());

        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &hostkey_bytes);
        write_ssh_string(&mut payload, &session_id);
        write_ssh_string(&mut payload, &sig_outer);
        payload.push(0u8);

        assert!(apply(&payload).is_none());
    }

    #[test]
    fn rsa_sha1_algorithm_returns_false() {
        let keypair = RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let payload = make_session_bind_payload_rsa(&keypair, "ssh-rsa", &[0x42u8; 32], false);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn rsa_unsupported_algorithm_returns_false() {
        let keypair = RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let payload = make_session_bind_payload_rsa(&keypair, "rsa-sha2-999", &[0x42u8; 32], false);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn empty_payload_returns_false() {
        assert!(apply(&[]).is_none());
    }

    #[test]
    fn truncated_after_hostkey_returns_false() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let private_key =
            ssh_key::PrivateKey::new(KeypairData::Ed25519(keypair.clone()), "").unwrap();
        let hostkey_bytes = private_key.public_key().to_bytes().unwrap();
        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &hostkey_bytes);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn truncated_after_session_id_returns_false() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let private_key =
            ssh_key::PrivateKey::new(KeypairData::Ed25519(keypair.clone()), "").unwrap();
        let hostkey_bytes = private_key.public_key().to_bytes().unwrap();
        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &hostkey_bytes);
        write_ssh_string(&mut payload, &[0x42u8; 32]);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn truncated_sig_outer_returns_false() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let private_key =
            ssh_key::PrivateKey::new(KeypairData::Ed25519(keypair.clone()), "").unwrap();
        let hostkey_bytes = private_key.public_key().to_bytes().unwrap();
        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &hostkey_bytes);
        write_ssh_string(&mut payload, &[0x42u8; 32]);
        payload.extend_from_slice(&100u32.to_be_bytes());
        payload.extend_from_slice(&[0u8; 5]);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn invalid_utf8_alg_name_returns_false() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let private_key =
            ssh_key::PrivateKey::new(KeypairData::Ed25519(keypair.clone()), "").unwrap();
        let hostkey_bytes = private_key.public_key().to_bytes().unwrap();
        let mut sig_outer = Vec::new();
        write_ssh_string(&mut sig_outer, &[0xFFu8, 0xFE]);
        write_ssh_string(&mut sig_outer, &[0u8; 64]);
        let mut payload = Vec::new();
        write_ssh_string(&mut payload, &hostkey_bytes);
        write_ssh_string(&mut payload, &[0x42u8; 32]);
        write_ssh_string(&mut payload, &sig_outer);
        payload.push(0u8);
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn invalid_boolean_is_rejected() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let mut payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        *payload.last_mut().unwrap() = 2u8;
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn missing_boolean_is_rejected() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let mut payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        payload.pop();
        assert!(apply(&payload).is_none());
    }

    #[test]
    fn host_fingerprint_populated_on_successful_verification() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        let state = apply(&payload).unwrap();
        assert!(
            state.host_fingerprint.starts_with("SHA256:"),
            "fingerprint should have SHA256: prefix, got: {}",
            state.host_fingerprint
        );
    }

    #[test]
    fn failed_verification_leaves_host_fingerprint_unchanged() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let mut payload = make_session_bind_payload_ed25519(&keypair, &[0x42u8; 32], false);
        let n = payload.len();
        payload[n - 2] ^= 0xFF; // tamper signature
        let mut state = SessionBindState::default();
        assert!(!state.parse_and_verify(&payload));
        assert!(
            state.host_fingerprint.is_empty(),
            "failed verification must not modify host_fingerprint"
        );
    }

    #[test]
    fn host_fingerprint_updates_on_rebind_with_different_key() {
        let keypair_a = Ed25519Keypair::random(&mut OsRng);
        let keypair_b = Ed25519Keypair::random(&mut OsRng);
        let mut state = SessionBindState::default();

        let payload_a = make_session_bind_payload_ed25519(&keypair_a, &[0x01u8; 32], false);
        assert!(state.parse_and_verify(&payload_a));
        let fingerprint_a = state.host_fingerprint.clone();
        assert!(!fingerprint_a.is_empty());

        let payload_b = make_session_bind_payload_ed25519(&keypair_b, &[0x02u8; 32], false);
        assert!(state.parse_and_verify(&payload_b));

        assert_ne!(
            fingerprint_a, state.host_fingerprint,
            "rebind with a different host key must update host_fingerprint"
        );
    }

    #[test]
    fn is_forwarding_latched_on_rebind() {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        let mut state = SessionBindState::default();

        let payload1 = make_session_bind_payload_ed25519(&keypair, &[0x01u8; 32], true);
        assert!(state.parse_and_verify(&payload1));
        assert!(state.is_forwarding);

        let payload2 = make_session_bind_payload_ed25519(&keypair, &[0x02u8; 32], false);
        assert!(state.parse_and_verify(&payload2));
        assert!(
            state.is_forwarding,
            "latch: is_forwarding must not be cleared by a non-forwarding rebind"
        );
    }
}
