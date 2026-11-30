//! The project's lists of multi-identity services (spec `security-model.md`
//! §8): a signed file a server reads when its operator chose to follow
//! them. The file is a compact JWS, `EdDSA`, signed by a key this server
//! carries; a file that does not verify, or is not newer than the copy held,
//! changes nothing.

use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use brigid_store::{HeldList, ListEntry, MultiIdentityLists};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use url::Url;

use crate::state::AppState;

/// Where the project publishes the lists (brig-id/waymarks).
pub const DEFAULT_URL: &str = "https://brig-id.github.io/waymarks/multi-identity.jws";

/// The keys the project signs the lists with, by `kid`: the public half,
/// `x` of an Ed25519 JWK. A new key comes with a release, before any list
/// is signed with it.
pub const KEYS: &[(&str, &str)] = &[(
    "lists-2026-11",
    "IQLKDDL0M4SYlOWe6o51xwXmG_vqqTb4cZOXPkjOizM",
)];

/// The most a server reads of the file.
pub const MAX_BYTES: usize = 256 * 1024;

/// How often a server reads it again.
pub const REFRESH: Duration = Duration::from_secs(6 * 3600);

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
struct Payload {
    list: String,
    version: u64,
    issued_at: i64,
    allow: Vec<ListEntry>,
    block: Vec<ListEntry>,
}

/// Checks `jws` against `keys` and returns the lists it holds.
///
/// # Errors
/// What is wrong with it, for the log.
pub fn verify(jws: &str, keys: &[(&str, &str)]) -> Result<HeldList, String> {
    let mut parts = jws.trim().split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a compact JWS".into());
    };
    let decode = |part: &str| {
        Base64UrlUnpadded::decode_vec(part).map_err(|_| "a part is not base64url".to_owned())
    };
    let head: Header =
        serde_json::from_slice(&decode(header)?).map_err(|e| format!("its header: {e}"))?;
    if head.alg != "EdDSA" || head.typ != "brigid-list+jws" {
        return Err("not a brig·id list signed with EdDSA".into());
    }
    let (_, x) = keys
        .iter()
        .find(|(kid, _)| *kid == head.kid)
        .ok_or_else(|| format!("signed by an unknown key, {}", head.kid))?;
    let key = DecodingKey::from_ed_components(x).map_err(|e| e.to_string())?;
    let message = format!("{header}.{payload}");
    let good = jsonwebtoken::crypto::verify(signature, message.as_bytes(), &key, Algorithm::EdDSA)
        .map_err(|e| e.to_string())?;
    if !good {
        return Err("its signature does not verify".into());
    }
    let body: Payload =
        serde_json::from_slice(&decode(payload)?).map_err(|e| format!("its content: {e}"))?;
    if body.list != "multi-identity" {
        return Err(format!("the list {:?}, not multi-identity", body.list));
    }
    for entry in body.allow.iter().chain(&body.block) {
        if crate::described::client_id_url(&entry.client_id).is_none() {
            return Err(format!("{:?} is not a client_id", entry.client_id));
        }
    }
    Ok(HeldList {
        version: body.version,
        issued_at: body.issued_at,
        allow: body.allow,
        block: body.block,
    })
}

/// What a reading of the lists did.
#[derive(Debug, PartialEq, Eq)]
pub enum Refreshed {
    /// The operator ignores the lists: nothing was read.
    Ignored,
    /// A newer version is now held.
    Kept(u64),
    /// The file is not newer than the copy held.
    Unchanged(u64),
}

/// Reads the lists if the operator follows them, and keeps them if newer.
///
/// # Errors
/// Why they could not be read or were refused; the copy held stays.
pub async fn refresh(state: &AppState) -> Result<Refreshed, String> {
    let store = &state.store;
    if store
        .multi_identity_lists()
        .await
        .map_err(|e| e.to_string())?
        == MultiIdentityLists::Ignored
    {
        return Ok(Refreshed::Ignored);
    }
    let address = store
        .multi_identity_lists_url()
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| DEFAULT_URL.to_owned());
    let url = Url::parse(&address).map_err(|e| format!("{address}: {e}"))?;
    let fetched = state.lists_fetcher.fetch(&url).await?;
    let text = String::from_utf8(fetched.body).map_err(|_| "not text".to_owned())?;
    let keys: Vec<(&str, &str)> = state
        .list_keys
        .iter()
        .map(|(kid, x)| (kid.as_str(), x.as_str()))
        .collect();
    let list = verify(&text, &keys)?;
    let version = list.version;
    if store
        .offer_multi_identity_list(&list)
        .await
        .map_err(|e| e.to_string())?
    {
        Ok(Refreshed::Kept(version))
    } else {
        Ok(Refreshed::Unchanged(version))
    }
}

/// [`refresh`], said in the log.
pub async fn refresh_and_log(state: &AppState) {
    match refresh(state).await {
        Ok(Refreshed::Ignored) => {}
        Ok(Refreshed::Kept(version)) => {
            tracing::info!(
                version,
                "the lists of multi-identity services: a newer version kept"
            );
        }
        Ok(Refreshed::Unchanged(version)) => {
            tracing::debug!(version, "the lists of multi-identity services: unchanged");
        }
        Err(e) => tracing::warn!(
            error = %e,
            "the lists of multi-identity services could not be read; the copy held stays"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(key: &SigningKey, kid: &str, payload: &serde_json::Value) -> String {
        let b64 =
            |v: &serde_json::Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
        let header =
            b64(&serde_json::json!({ "alg": "EdDSA", "typ": "brigid-list+jws", "kid": kid }));
        let body = b64(payload);
        let signature = key.sign(format!("{header}.{body}").as_bytes());
        format!(
            "{header}.{body}.{}",
            Base64UrlUnpadded::encode_string(&signature.to_bytes())
        )
    }

    fn entry(client_id: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": client_id, "name": "Chat", "reason": "criteria 1-4",
            "contact": "a@chat.example", "since": "2026-12-01"
        })
    }

    #[test]
    fn a_list_verifies_only_with_a_key_carried_and_its_own_signature() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let x = Base64UrlUnpadded::encode_string(key.verifying_key().as_bytes());
        let keys = [("test-1", x.as_str())];
        let payload = serde_json::json!({
            "list": "multi-identity", "version": 4, "issued_at": 1,
            "allow": [entry("https://chat.example/client.json")], "block": []
        });

        let list = verify(&signed(&key, "test-1", &payload), &keys).unwrap();
        assert_eq!(list.version, 4);
        assert_eq!(list.allow[0].client_id, "https://chat.example/client.json");

        // Another key, an unknown kid, a changed payload, another list.
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(verify(&signed(&other, "test-1", &payload), &keys).is_err());
        assert!(verify(&signed(&key, "test-2", &payload), &keys).is_err());
        let jws = signed(&key, "test-1", &payload);
        let mut parts: Vec<&str> = jws.split('.').collect();
        let tampered = Base64UrlUnpadded::encode_string(
            payload
                .to_string()
                .replace("\"version\":4", "\"version\":9")
                .as_bytes(),
        );
        parts[1] = &tampered;
        assert!(verify(&parts.join("."), &keys).is_err());
        let mut wrong = payload.clone();
        wrong["list"] = "other".into();
        assert!(verify(&signed(&key, "test-1", &wrong), &keys).is_err());
        let mut bad = payload;
        bad["allow"] = serde_json::json!([entry("http://chat.example/client.json")]);
        assert!(verify(&signed(&key, "test-1", &bad), &keys).is_err());
    }

    #[test]
    fn the_project_key_is_a_valid_ed25519_key() {
        for (_, x) in KEYS {
            assert!(DecodingKey::from_ed_components(x).is_ok());
            assert_eq!(Base64UrlUnpadded::decode_vec(x).unwrap().len(), 32);
        }
    }
}
