use std::fmt;

use base64ct::{Base64UrlUnpadded, Encoding};
use hkdf::Hkdf;
use sha3::Sha3_256;

use uuid::Uuid;

/// A Virtual Stable Identifier (VSID): the `sub` a relying party sees for an
/// identity (spec `protocol.md` §2). Stable per `(identity, client_id)`, and
/// different for every `client_id`, so two relying parties can't link their
/// users. Computed from the identity's UUID: renaming the account, moving the
/// server to another domain or rotating the master key changes no VSID.
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vsid(String);

impl Vsid {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Vsid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// `HKDF-SHA3-256(ikm = secret, info = label || id (16 bytes) ||
/// u32_be(len(client_id)) || client_id)[..32]`, unpadded base64url. The id has
/// a fixed length and `client_id` is length-prefixed, so the input is
/// unambiguous; `label` versions the construction.
fn derive_subject(label: &[u8], id: Uuid, client_id: &str, secret: &[u8]) -> Vsid {
    let mut info = Vec::with_capacity(label.len() + 16 + 4 + client_id.len());
    info.extend_from_slice(label);
    info.extend_from_slice(id.as_bytes());
    info.extend_from_slice(&(client_id.len() as u32).to_be_bytes());
    info.extend_from_slice(client_id.as_bytes());
    // `secret` is 32 random (or HKDF-derived) bytes: used as IKM with no salt.
    let hk = Hkdf::<Sha3_256>::new(None, secret);
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .expect("32 bytes always fits within HKDF output limit");
    Vsid(Base64UrlUnpadded::encode_string(&okm))
}

/// The VSID of identity `identity_id` at relying party `client_id`
/// (`info` label `brigid-vsid-v2`). `secret` is the deployment's VSID secret
/// (spec `protocol.md` §2).
pub fn identity_vsid(identity_id: Uuid, client_id: &str, secret: &[u8]) -> Vsid {
    derive_subject(b"brigid-vsid-v2", identity_id, client_id, secret)
}

/// The PSID of projection `projection_id` at relying party `client_id`
/// (`info` label `brigid-projection-v1`, spec `protocol.md` §2): the `sub`
/// a multi-identity service receives. Derived like a VSID, under another
/// label, so that it never equals the VSID of any identity.
pub fn projection_psid(projection_id: Uuid, client_id: &str, secret: &[u8]) -> Vsid {
    derive_subject(b"brigid-projection-v1", projection_id, client_id, secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7u8; 32];

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[test]
    fn deterministic() {
        assert_eq!(
            identity_vsid(id(1), "app1", &SECRET),
            identity_vsid(id(1), "app1", &SECRET)
        );
    }

    #[test]
    fn different_client_different_vsid() {
        assert_ne!(
            identity_vsid(id(1), "app1", &SECRET),
            identity_vsid(id(1), "app2", &SECRET)
        );
    }

    #[test]
    fn different_identity_different_vsid() {
        assert_ne!(
            identity_vsid(id(1), "app1", &SECRET),
            identity_vsid(id(2), "app1", &SECRET)
        );
    }

    #[test]
    fn depends_on_the_secret() {
        assert_ne!(
            identity_vsid(id(1), "app1", &SECRET),
            identity_vsid(id(1), "app1", &[8u8; 32])
        );
    }

    #[test]
    fn client_id_is_length_prefixed() {
        // Without the prefix, ("a", id) and ("", id ‖ "a") could meet; with a
        // fixed-length id they can't, and the prefix covers the rest.
        assert_ne!(
            identity_vsid(id(1), "ab", &SECRET),
            identity_vsid(id(1), "a", &SECRET)
        );
    }

    /// Pins the formula: an accidental change would move every VSID.
    #[test]
    fn known_answer() {
        let v = identity_vsid(id(1), "https://rp.example", &SECRET);
        assert_eq!(v.as_str().len(), 43);
        assert_eq!(v.as_str(), KNOWN_VSID, "VSID v2 formula changed");
    }

    #[test]
    fn a_psid_is_not_a_vsid_and_depends_on_the_client() {
        let psid = projection_psid(id(1), "https://rp.example", &SECRET);
        assert_eq!(psid.as_str().len(), 43);
        assert_ne!(psid, identity_vsid(id(1), "https://rp.example", &SECRET));
        assert_ne!(
            psid,
            projection_psid(id(1), "https://other.example", &SECRET)
        );
        assert_ne!(psid, projection_psid(id(2), "https://rp.example", &SECRET));
        assert_eq!(psid, projection_psid(id(1), "https://rp.example", &SECRET));
    }

    // Recomputed independently (Python hmac + sha3_256, HKDF per RFC 5869).
    const KNOWN_VSID: &str = "II-Ekb91b_YeEn5OsWse5EwHrg7DMPI6daf30K1JQoE";
}
