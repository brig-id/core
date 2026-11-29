//! Zero-trust storage operations and the [`EncryptedStore`] wrapper.
//!
//! Every sensitive field is encrypted with a per-user HKDF-derived key
//! before writing to the database. A raw DB dump must never expose readable secrets.

use std::collections::{BTreeMap, BTreeSet};

use brigid_crypto::{EncryptedBlob, MasterKey};
use brigid_identity::{Attribute, Attributes, Need};
use sqlx::{AnyPool, Row as _, any::AnyPoolOptions};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    model::{
        AcmeSecret, Client, ClientList, ClientPolicy, Credential, Decision, Grant, Identity,
        LinkKind, RecoveryStatus, StoredOidcKey, User,
    },
};

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Derive a 32-byte per-user encryption key (HKDF-SHA3-256).
///
/// HKDF-SHA3-256 with a 32-byte output is unconditionally infallible; the
/// `Result` is an artefact of the RustCrypto API surface.
pub(crate) fn user_key(master: &MasterKey, user_id: &Uuid) -> Result<Zeroizing<[u8; 32]>> {
    brigid_crypto::hkdf::derive_user_key(master, user_id.as_bytes(), b"store-fields")
        .map_err(crate::Error::from)
}

/// The key that encrypts OIDC signing seeds: derived from the master key with
/// a fixed context, so it changes (and the seeds are re-encrypted) on rotation.
fn oidc_seed_key(master: &MasterKey) -> Result<Zeroizing<[u8; 32]>> {
    brigid_crypto::hkdf::derive_user_key(master, b"oidc-signing-keys", b"store-fields")
        .map_err(crate::Error::from)
}

/// Unix time in seconds, as the `sessions` table stores it. A clock set
/// before 1970 reads as 0.
pub(crate) fn now_unix() -> i64 {
    helpers4::time::unix_now().map_or(0, |secs| secs as i64)
}

/// The key that encrypts the rows of `server_secrets`.
pub(crate) fn server_secret_key(master: &MasterKey) -> Result<Zeroizing<[u8; 32]>> {
    brigid_crypto::hkdf::derive_user_key(master, b"server-secrets", b"store-fields")
        .map_err(crate::Error::from)
}

/// Compute a stable, deterministic lookup index for `username@server`.
///
/// Because `username` and `server` are stored encrypted, we cannot do a SQL
/// `WHERE` on those columns. Instead we store an HKDF-derived index that is
/// consistent across calls for the same master key and `username@server` pair,
/// enabling an indexed lookup without leaking the plaintext values.
///
/// Both fields are length-prefixed (u32 BE) before being fed into HKDF to
/// prevent ambiguous collisions between inputs such as
/// `(username="a@b", server="c")` and `(username="a", server="b@c")`.
///
/// Index = hex(HKDF-SHA3-256(master, len||username||len||server, b"username-lookup"))
fn username_index(master: &MasterKey, username: &str, server: &str) -> Result<String> {
    let ulen = (username.len() as u32).to_be_bytes();
    let slen = (server.len() as u32).to_be_bytes();
    let mut input = Vec::with_capacity(8 + username.len() + server.len());
    input.extend_from_slice(&ulen);
    input.extend_from_slice(username.as_bytes());
    input.extend_from_slice(&slen);
    input.extend_from_slice(server.as_bytes());
    let key = brigid_crypto::hkdf::derive_user_key(master, &input, b"username-lookup")
        .map_err(crate::Error::from)?;
    Ok(helpers4::hex::encode(&*key))
}

/// Keyed lookup index of a recovery code's recovery id (spec `protocol.md` §7), the same
/// construction as [`username_index`] with its own context.
fn recovery_index(master: &MasterKey, recovery_id: &[u8]) -> Result<String> {
    let key = brigid_crypto::hkdf::derive_user_key(master, recovery_id, b"recovery-lookup")
        .map_err(crate::Error::from)?;
    Ok(helpers4::hex::encode(&*key))
}

/// Encrypt `plaintext` with `key`; returns the serialised nonce+ciphertext blob.
///
/// AES-256-GCM encryption with a valid 32-byte key is unconditionally
/// infallible; `map_err` propagates the (unreachable) error without creating a
/// dead closure region.
pub(crate) fn enc(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    brigid_crypto::aes::encrypt(key, plaintext)
        .map(|blob| blob.to_bytes())
        .map_err(crate::Error::from)
}

/// Decrypt a raw blob (nonce+ciphertext) with `key`; returns plaintext bytes.
pub(crate) fn dec(key: &[u8; 32], raw: &[u8]) -> Result<Vec<u8>> {
    let blob = EncryptedBlob::from_bytes(raw).map_err(|_| Error::InvalidBlob)?;
    let plaintext = brigid_crypto::aes::decrypt(key, &blob)?;
    let bytes: &[u8] = &plaintext;
    Ok(bytes.to_vec())
}

// ---------------------------------------------------------------------------
// Standalone public functions
// ---------------------------------------------------------------------------

/// Encrypt and INSERT a [`User`] into the database.
///
/// `username` and `server` are encrypted with a per-user
/// HKDF-derived key before storage. A deterministic `username_index` is
/// computed and stored to enable lookups without exposing plaintext.
pub async fn store_user(pool: &AnyPool, master: &MasterKey, user: &User) -> Result<()> {
    let key = user_key(master, &user.id)?;
    let username_enc = enc(&key, user.username.as_bytes())?;
    let server_enc = enc(&key, user.server.as_bytes())?;
    let created_at = user
        .created_at
        .format(&Rfc3339)
        .map_err(|e| Error::Time(e.to_string()))?;
    let idx = username_index(master, &user.username, &user.server)?;

    sqlx::query(
        "INSERT INTO users (id, username, server, created_at, username_index) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(user.id.to_string())
    .bind(username_enc)
    .bind(server_enc)
    .bind(created_at)
    .bind(idx)
    .execute(pool)
    .await
    .map_err(map_sqlx_unique)?;

    Ok(())
}

/// Map a `sqlx::Error` to [`Error::Duplicate`] when the underlying database
/// reports a UNIQUE constraint violation (e.g. concurrent registration of the
/// same username). Other errors are propagated as `Error::Database`.
fn map_sqlx_unique(e: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db_err) = e
        && db_err.is_unique_violation()
    {
        return Error::Duplicate;
    }
    Error::Database(e)
}

/// Look up a [`User`] by `username` and `server`, using the deterministic
/// `username_index` for the WHERE clause.
///
/// Returns `None` if no matching user exists.
pub async fn fetch_user_by_username(
    pool: &AnyPool,
    master: &MasterKey,
    username: &str,
    server: &str,
) -> Result<Option<User>> {
    let idx = username_index(master, username, server)?;

    let row =
        sqlx::query("SELECT id, username, server, created_at FROM users WHERE username_index = $1")
            .bind(&idx)
            .fetch_optional(pool)
            .await?;

    let Some(row) = row else { return Ok(None) };

    let id_str: String = row.try_get("id")?;
    let id: Uuid = id_str.parse()?;
    let key = user_key(master, &id)?;

    let username_raw: Vec<u8> = row.try_get("username")?;
    let server_raw: Vec<u8> = row.try_get("server")?;
    let created_at_str: String = row.try_get("created_at")?;

    let username = String::from_utf8(dec(&key, &username_raw)?)?;
    let server = String::from_utf8(dec(&key, &server_raw)?)?;
    let created_at =
        OffsetDateTime::parse(&created_at_str, &Rfc3339).map_err(|e| Error::Time(e.to_string()))?;

    Ok(Some(User {
        id,
        username,
        server,
        created_at,
    }))
}

/// Fetch a [`User`] by ID, decrypting sensitive fields on read.
pub async fn fetch_user(pool: &AnyPool, master: &MasterKey, user_id: Uuid) -> Result<Option<User>> {
    let row = sqlx::query("SELECT id, username, server, created_at FROM users WHERE id = $1")
        .bind(user_id.to_string())
        .fetch_optional(pool)
        .await?;

    let Some(row) = row else { return Ok(None) };

    let id_str: String = row.try_get("id")?;
    let id: Uuid = id_str.parse()?;
    let key = user_key(master, &id)?;

    let username_raw: Vec<u8> = row.try_get("username")?;
    let server_raw: Vec<u8> = row.try_get("server")?;
    let created_at_str: String = row.try_get("created_at")?;

    let username = String::from_utf8(dec(&key, &username_raw)?)?;
    let server = String::from_utf8(dec(&key, &server_raw)?)?;
    let created_at =
        OffsetDateTime::parse(&created_at_str, &Rfc3339).map_err(|e| Error::Time(e.to_string()))?;

    Ok(Some(User {
        id,
        username,
        server,
        created_at,
    }))
}

/// Encrypt and INSERT a [`Credential`] into the database.
pub async fn store_credential(pool: &AnyPool, master: &MasterKey, cred: &Credential) -> Result<()> {
    let key = user_key(master, &cred.user_id)?;
    let data_enc = enc(&key, &cred.data)?;

    sqlx::query("INSERT INTO webauthn_credentials (id, user_id, data) VALUES ($1, $2, $3)")
        .bind(cred.id.to_string())
        .bind(cred.user_id.to_string())
        .bind(data_enc)
        .execute(pool)
        .await?;

    Ok(())
}

/// UPDATE the encrypted `data` blob for an existing [`Credential`] row.
///
/// Used when WebAuthn advances the signature counter after a successful
/// authentication — the credential's serialised `Passkey` state is updated
/// in-place rather than inserting a duplicate row.
pub async fn update_credential(
    pool: &AnyPool,
    master: &MasterKey,
    cred: &Credential,
) -> Result<()> {
    let key = user_key(master, &cred.user_id)?;
    let data_enc = enc(&key, &cred.data)?;

    // Match on (id, user_id) — not id alone. The encrypted `data` blob is
    // wrapped under the caller-supplied `cred.user_id`'s per-user key, so an
    // UPDATE that matched only on `id` and was called with a mismatched
    // `user_id` would overwrite an existing row with ciphertext readable only
    // under a different user's key, corrupting that credential beyond
    // recovery. The extra predicate makes the mismatch a clean `NotFound`.
    let result =
        sqlx::query("UPDATE webauthn_credentials SET data = $1 WHERE id = $2 AND user_id = $3")
            .bind(data_enc)
            .bind(cred.id.to_string())
            .bind(cred.user_id.to_string())
            .execute(pool)
            .await?;

    // Guard against silent counter desync: a concurrent credential deletion
    // (or a (id, user_id) mismatch — see WHERE clause above) would otherwise
    // make a no-op UPDATE look successful.
    if result.rows_affected() == 0 {
        return Err(Error::NotFound);
    }

    Ok(())
}

/// DELETE a [`Credential`] by `(user_id, cred_id)`.
///
/// The double-column predicate prevents cross-user deletion: a caller who
/// knows `cred_id` but not the matching `user_id` cannot remove it. Returns
/// [`Error::NotFound`] when zero rows are affected (credential absent or
/// `user_id` mismatch), letting callers distinguish a legitimate 404 from an
/// authorisation failure without leaking whether the ID exists at all.
pub async fn delete_credential(pool: &AnyPool, user_id: Uuid, cred_id: Uuid) -> Result<()> {
    let result = sqlx::query("DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2")
        .bind(cred_id.to_string())
        .bind(user_id.to_string())
        .execute(pool)
        .await?;

    if result.rows_affected() == 0 {
        return Err(Error::NotFound);
    }

    Ok(())
}

/// Fetch all [`Credential`]s for a user, decrypting `data` on read.
pub async fn fetch_credentials(
    pool: &AnyPool,
    master: &MasterKey,
    user_id: Uuid,
) -> Result<Vec<Credential>> {
    let rows = sqlx::query("SELECT id, user_id, data FROM webauthn_credentials WHERE user_id = $1")
        .bind(user_id.to_string())
        .fetch_all(pool)
        .await?;

    let key = user_key(master, &user_id)?;
    let mut creds = Vec::with_capacity(rows.len());

    for row in rows {
        let id_str: String = row.try_get("id")?;
        let id: Uuid = id_str.parse()?;
        let data_raw: Vec<u8> = row.try_get("data")?;
        let data = dec(&key, &data_raw)?;
        creds.push(Credential { id, user_id, data });
    }

    Ok(creds)
}

/// Longest passkey label, in characters.
pub const CREDENTIAL_LABEL_MAX_CHARS: usize = 64;

/// Name a passkey of `user_id` (trimmed; empty clears the label).
/// [`Error::NotFound`] when the passkey is not the user's.
pub async fn set_credential_label(
    pool: &AnyPool,
    master: &MasterKey,
    user_id: Uuid,
    cred_id: Uuid,
    label: &str,
) -> Result<()> {
    let label = label.trim();
    if label.chars().count() > CREDENTIAL_LABEL_MAX_CHARS || label.chars().any(char::is_control) {
        return Err(Error::InvalidLabel);
    }
    let key = user_key(master, &user_id)?;
    let label_enc = if label.is_empty() {
        None
    } else {
        Some(enc(&key, label.as_bytes())?)
    };
    let result =
        sqlx::query("UPDATE webauthn_credentials SET label = $1 WHERE id = $2 AND user_id = $3")
            .bind(label_enc)
            .bind(cred_id.to_string())
            .bind(user_id.to_string())
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// The labels of `user_id`'s named passkeys, by credential id.
pub async fn fetch_credential_labels(
    pool: &AnyPool,
    master: &MasterKey,
    user_id: Uuid,
) -> Result<std::collections::HashMap<Uuid, String>> {
    let rows = sqlx::query(
        "SELECT id, label FROM webauthn_credentials WHERE user_id = $1 AND label IS NOT NULL",
    )
    .bind(user_id.to_string())
    .fetch_all(pool)
    .await?;
    let key = user_key(master, &user_id)?;
    rows.iter()
        .map(|row| {
            let id: Uuid = row.try_get::<String, _>("id")?.parse()?;
            let label = String::from_utf8(dec(&key, &row.try_get::<Vec<u8>, _>("label")?)?)?;
            Ok((id, label))
        })
        .collect()
}

/// `value` as JSON, encrypted under `key`.
pub(crate) fn enc_json<T: serde::Serialize>(key: &[u8; 32], value: &T) -> Result<Vec<u8>> {
    let json = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::InvalidBlob)?);
    enc(key, &json)
}

/// What [`enc_json`] wrote.
pub(crate) fn dec_json<T: serde::de::DeserializeOwned>(key: &[u8; 32], raw: &[u8]) -> Result<T> {
    let json = Zeroizing::new(dec(key, raw)?);
    serde_json::from_slice(&json).map_err(|_| Error::InvalidBlob)
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

/// The attributes as they are stored: validated, encrypted, and nothing at
/// all when there are none.
fn enc_attributes(key: &[u8; 32], attributes: &Attributes) -> Result<Option<Vec<u8>>> {
    let attributes = brigid_identity::validate_attributes(attributes)?;
    if attributes.is_empty() {
        return Ok(None);
    }
    enc_json(key, &attributes).map(Some)
}

fn fmt_time(t: OffsetDateTime) -> Result<String> {
    t.format(&Rfc3339).map_err(|e| Error::Time(e.to_string()))
}

/// Validate and INSERT an [`Identity`]; `name` and `description` are
/// encrypted with the owning account's key. The account must exist.
///
/// The name is trimmed and the fields validated (`brigid_identity::profile`);
/// the stored values are the validated ones.
pub async fn store_identity(pool: &AnyPool, master: &MasterKey, identity: &Identity) -> Result<()> {
    insert_identity(pool, master, identity, None).await
}

/// INSERTs `identity`; with `within`, only while its account has fewer
/// identities than that ([`Error::LimitReached`] otherwise, nothing written).
/// One statement: two requests at once cannot both pass the limit.
async fn insert_identity<'e, E>(
    executor: E,
    master: &MasterKey,
    identity: &Identity,
    within: Option<u32>,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let name = brigid_identity::validate_name(&identity.name)?;
    brigid_identity::validate_logo(&identity.logo)?;
    brigid_identity::validate_color(&identity.color)?;
    let description = match &identity.description {
        Some(d) => brigid_identity::validate_description(d)?,
        None => None,
    };

    let key = user_key(master, &identity.account_id)?;
    let done = sqlx::query(
        "INSERT INTO identities \
         (id, account_id, name, logo, description, attributes, created_at, updated_at, color) \
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $12 \
         WHERE CAST($9 AS BIGINT) IS NULL \
            OR (SELECT COUNT(*) FROM identities WHERE account_id = $10) < CAST($11 AS BIGINT)",
    )
    .bind(identity.id.to_string())
    .bind(identity.account_id.to_string())
    .bind(enc(&key, name.as_bytes())?)
    .bind(&identity.logo)
    .bind(description.map(|d| enc(&key, d.as_bytes())).transpose()?)
    .bind(enc_attributes(&key, &identity.attributes)?)
    .bind(fmt_time(identity.created_at)?)
    .bind(fmt_time(identity.updated_at)?)
    .bind(within.map(i64::from))
    .bind(identity.account_id.to_string())
    .bind(within.map(i64::from))
    .bind(&identity.color)
    .execute(executor)
    .await
    .map_err(map_sqlx_unique)?;
    if let Some(limit) = within
        && done.rows_affected() == 0
    {
        return Err(Error::LimitReached(
            crate::Limit::IdentitiesPerAccount,
            limit,
        ));
    }
    Ok(())
}

fn identity_from_row(master: &MasterKey, row: &sqlx::any::AnyRow) -> Result<Identity> {
    let id: Uuid = row.try_get::<String, _>("id")?.parse()?;
    let account_id: Uuid = row.try_get::<String, _>("account_id")?.parse()?;
    let key = user_key(master, &account_id)?;

    let name = String::from_utf8(dec(&key, &row.try_get::<Vec<u8>, _>("name")?)?)?;
    let description = row
        .try_get::<Option<Vec<u8>>, _>("description")?
        .map(|raw| dec(&key, &raw).and_then(|b| Ok(String::from_utf8(b)?)))
        .transpose()?;
    let attributes = row
        .try_get::<Option<Vec<u8>>, _>("attributes")?
        .map(|raw| dec_json::<Attributes>(&key, &raw))
        .transpose()?
        .unwrap_or_default();
    let parse = |col: &str| -> Result<OffsetDateTime> {
        OffsetDateTime::parse(&row.try_get::<String, _>(col)?, &Rfc3339)
            .map_err(|e| Error::Time(e.to_string()))
    };

    Ok(Identity {
        id,
        account_id,
        name,
        logo: row.try_get("logo")?,
        color: row.try_get("color")?,
        description,
        attributes,
        created_at: parse("created_at")?,
        updated_at: parse("updated_at")?,
    })
}

/// The columns of an identity, in the order `identity_from_row` reads them.
/// A macro, so that every query stays a string fixed at compile time.
macro_rules! identity_columns {
    () => {
        "id, account_id, name, logo, color, description, attributes, created_at, updated_at"
    };
}

/// Fetch one identity, only if it belongs to `account_id`.
pub async fn fetch_identity(
    pool: &AnyPool,
    master: &MasterKey,
    account_id: Uuid,
    identity_id: Uuid,
) -> Result<Option<Identity>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        identity_columns!(),
        " FROM identities WHERE id = $1 AND account_id = $2"
    ))
    .bind(identity_id.to_string())
    .bind(account_id.to_string())
    .fetch_optional(pool)
    .await?;
    row.map(|r| identity_from_row(master, &r)).transpose()
}

/// All identities of an account, oldest first.
pub async fn fetch_identities(
    pool: &AnyPool,
    master: &MasterKey,
    account_id: Uuid,
) -> Result<Vec<Identity>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        identity_columns!(),
        " FROM identities WHERE account_id = $1 ORDER BY created_at, id"
    ))
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await?;
    rows.iter().map(|r| identity_from_row(master, r)).collect()
}

/// Change an identity's labels (name, logo, colour, description) and its attributes,
/// and bump `updated_at`. [`Error::NotFound`] when the identity does not
/// exist or belongs to another account.
pub async fn update_identity(
    pool: &AnyPool,
    master: &MasterKey,
    identity: &Identity,
) -> Result<()> {
    let name = brigid_identity::validate_name(&identity.name)?;
    brigid_identity::validate_logo(&identity.logo)?;
    brigid_identity::validate_color(&identity.color)?;
    let description = match &identity.description {
        Some(d) => brigid_identity::validate_description(d)?,
        None => None,
    };

    let key = user_key(master, &identity.account_id)?;
    let result = sqlx::query(
        "UPDATE identities SET name = $1, logo = $2, description = $3, attributes = $4, \
         updated_at = $5, color = $8 WHERE id = $6 AND account_id = $7",
    )
    .bind(enc(&key, name.as_bytes())?)
    .bind(&identity.logo)
    .bind(description.map(|d| enc(&key, d.as_bytes())).transpose()?)
    .bind(enc_attributes(&key, &identity.attributes)?)
    .bind(fmt_time(OffsetDateTime::now_utc())?)
    .bind(identity.id.to_string())
    .bind(identity.account_id.to_string())
    .bind(&identity.color)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// Delete an identity of `account_id`. [`Error::NotFound`] when absent.
pub async fn delete_identity(pool: &AnyPool, account_id: Uuid, identity_id: Uuid) -> Result<()> {
    let result = sqlx::query("DELETE FROM identities WHERE id = $1 AND account_id = $2")
        .bind(identity_id.to_string())
        .bind(account_id.to_string())
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// Puts a SQLite file in write-ahead-log mode, before the pool opens it.
///
/// In SQLite's default rollback-journal mode a reader holds a lock that
/// stops a writer from committing, and the connections of one pool wait on
/// each other: under a few concurrent sign-ups, requests waited out the
/// five-second busy timeout and failed with "database is locked" (measured
/// with `brigid-bench`, core#135). In WAL mode readers never block the
/// writer, and writers wait on each other only for the commit.
///
/// The mode is written in the file, so it holds for every later connection
/// and for the tools that open the file (`backup` reads it through the
/// online backup API; Litestream, beside grove, needs this mode and set it
/// itself until now). It is set on a connection of its own, before any
/// other is open, as changing it needs. A file opened read-only keeps its
/// mode.
async fn write_ahead_log(url: &str) -> Result<()> {
    use sqlx::Connection as _;
    if url.contains("mode=ro") {
        return Ok(());
    }
    let mut conn = sqlx::AnyConnection::connect(url).await?;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode = WAL")
        .fetch_one(&mut conn)
        .await?;
    conn.close().await?;
    if mode.eq_ignore_ascii_case("wal") {
        Ok(())
    } else {
        // A file system without shared memory (a network share) refuses it.
        Err(Error::Database(sqlx::Error::Configuration(
            format!("SQLite refused write-ahead-log mode for this file (it stays {mode})").into(),
        )))
    }
}

// ---------------------------------------------------------------------------
// EncryptedStore wrapper
// ---------------------------------------------------------------------------

/// Owns a connection pool and a master key; enforces zero-trust storage on all
/// operations.
pub struct EncryptedStore {
    pub(crate) pool: AnyPool,
    pub(crate) master: MasterKey,
    /// The database is SQLite: a transaction that writes starts with
    /// `BEGIN IMMEDIATE` ([`Self::begin_write`]).
    pub(crate) sqlite: bool,
}

impl EncryptedStore {
    /// Open the database at `database_url`, bring its schema up to date, and
    /// return an `EncryptedStore`. A SQLite file is created when missing; a
    /// PostgreSQL database must exist, and needs the feature `postgres`.
    pub async fn new(database_url: &str, master: MasterKey) -> Result<Self> {
        let store = Self::connect(database_url, master, None).await?;
        store.migrate().await?;
        Ok(store)
    }

    /// Open the database at `database_url` as it is: nothing is created and
    /// the schema is not touched. For a node of a server made of several,
    /// which never changes the schema ([`crate::nodes`]); `connections` is
    /// the most it opens to the database (the driver's default when `None`).
    pub async fn connect(
        database_url: &str,
        master: MasterKey,
        connections: Option<u32>,
    ) -> Result<Self> {
        sqlx::any::install_default_drivers();
        let mut options = AnyPoolOptions::new();
        if let Some(connections) = connections {
            options = options.max_connections(connections.max(1));
        }
        let sqlite = !crate::is_postgres(database_url);
        let pool = if crate::is_postgres(database_url) {
            // A request waits this long for the database, not the driver's
            // thirty seconds: while a database fails over, a node answers
            // that it is not ready instead of keeping every request open.
            options
                .acquire_timeout(std::time::Duration::from_secs(5))
                .connect(database_url)
                .await?
        } else if database_url.contains(":memory:") {
            // For in-memory SQLite each connection gets its own empty database.
            // Restrict the pool to a single connection so all operations share the
            // same in-memory database (used in tests; does not affect file-backed DBs).
            options.max_connections(1).connect(database_url).await?
        } else {
            // The file is created when it is missing.
            let url = if database_url.contains('?') {
                database_url.to_owned()
            } else {
                format!("{database_url}?mode=rwc")
            };
            write_ahead_log(&url).await?;
            options.connect(&url).await?
        };
        Ok(Self {
            pool,
            master,
            sqlite,
        })
    }

    /// A transaction that writes. On SQLite it takes the write lock when it
    /// begins (`BEGIN IMMEDIATE`): a deferred transaction that reads first
    /// and then writes fails at once with "database is locked" when another
    /// connection wrote in between, without waiting (seen under load with
    /// `brigid-bench`); an immediate one waits its turn like a single
    /// statement. PostgreSQL needs nothing of the kind.
    pub(crate) async fn begin_write(&self) -> Result<sqlx::Transaction<'static, sqlx::Any>> {
        Ok(if self.sqlite {
            self.pool.begin_with("BEGIN IMMEDIATE").await?
        } else {
            self.pool.begin().await?
        })
    }

    /// Whether the database is PostgreSQL.
    pub(crate) async fn postgres(&self) -> Result<bool> {
        Ok(self.pool.acquire().await?.backend_name() == "PostgreSQL")
    }

    /// Brings the schema up to date. [`Self::new`] does it; what initialises
    /// a server made of several nodes does it once for all of them.
    pub async fn migrate(&self) -> Result<()> {
        #[cfg(feature = "postgres")]
        if self.postgres().await? {
            crate::MIGRATOR_POSTGRES.run(&self.pool).await?;
            return Ok(());
        }
        // Without the driver, a PostgreSQL address failed to connect.
        crate::MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub async fn store_user(&self, user: &User) -> Result<()> {
        store_user(&self.pool, &self.master, user).await
    }

    pub async fn fetch_user(&self, user_id: Uuid) -> Result<Option<User>> {
        fetch_user(&self.pool, &self.master, user_id).await
    }

    pub async fn store_credential(&self, cred: &Credential) -> Result<()> {
        store_credential(&self.pool, &self.master, cred).await
    }

    pub async fn update_credential(&self, cred: &Credential) -> Result<()> {
        update_credential(&self.pool, &self.master, cred).await
    }

    pub async fn fetch_credentials(&self, user_id: Uuid) -> Result<Vec<Credential>> {
        fetch_credentials(&self.pool, &self.master, user_id).await
    }

    pub async fn delete_credential(&self, user_id: Uuid, cred_id: Uuid) -> Result<()> {
        delete_credential(&self.pool, user_id, cred_id).await
    }

    pub async fn set_credential_label(
        &self,
        user_id: Uuid,
        cred_id: Uuid,
        label: &str,
    ) -> Result<()> {
        set_credential_label(&self.pool, &self.master, user_id, cred_id, label).await
    }

    pub async fn fetch_credential_labels(
        &self,
        user_id: Uuid,
    ) -> Result<std::collections::HashMap<Uuid, String>> {
        fetch_credential_labels(&self.pool, &self.master, user_id).await
    }

    // -- OIDC signing keys (core#22) ------------------------------------------

    /// Every stored signing key, the current one first, then retired ones,
    /// newest first.
    pub async fn oidc_signing_keys(&self) -> Result<Vec<StoredOidcKey>> {
        let rows = sqlx::query(
            "SELECT kid, seed, created_at, retired_at FROM oidc_keys \
             ORDER BY retired_at IS NOT NULL, created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let key = oidc_seed_key(&self.master)?;
        let parse =
            |s: String| OffsetDateTime::parse(&s, &Rfc3339).map_err(|e| Error::Time(e.to_string()));
        rows.into_iter()
            .map(|row| {
                let plain = Zeroizing::new(dec(&key, &row.try_get::<Vec<u8>, _>("seed")?)?);
                let seed: [u8; 32] = plain
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::InvalidBlob)?;
                Ok(StoredOidcKey {
                    kid: row.try_get("kid")?,
                    seed: Zeroizing::new(seed),
                    created_at: parse(row.try_get("created_at")?)?,
                    retired_at: row
                        .try_get::<Option<String>, _>("retired_at")?
                        .map(parse)
                        .transpose()?,
                })
            })
            .collect()
    }

    /// Store `seed` as the new current signing key and retire the previous
    /// current one (it keeps verifying until [`Self::prune_oidc_keys`]).
    pub async fn add_oidc_signing_key(&self, kid: &str, seed: &[u8; 32]) -> Result<()> {
        let key = oidc_seed_key(&self.master)?;
        let now = fmt_time(OffsetDateTime::now_utc())?;
        let mut tx = self.begin_write().await?;
        sqlx::query("UPDATE oidc_keys SET retired_at = $1 WHERE retired_at IS NULL")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO oidc_keys (kid, seed, created_at) VALUES ($1, $2, $3)")
            .bind(kid)
            .bind(enc(&key, seed)?)
            .bind(&now)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_unique)?;
        tx.commit().await?;
        Ok(())
    }

    // -- VSID secret -----------------------------------------------------------

    /// The VSID secret: the keying material of every VSID.
    ///
    /// 32 random bytes, drawn at the first call on a database and stored. A
    /// master key rotation re-encrypts it, so VSIDs survive the rotation.
    pub async fn vsid_secret(&self) -> Result<Zeroizing<[u8; 32]>> {
        let key = server_secret_key(&self.master)?;
        let mut tx = self.begin_write().await?;
        let stored: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'vsid'")
                .fetch_optional(&mut *tx)
                .await?;
        let secret = match stored {
            Some(raw) => Zeroizing::new(dec(&key, &raw)?),
            None => {
                let secret = Zeroizing::new(helpers4::random::random_bytes(32)?);
                sqlx::query("INSERT INTO server_secrets (name, value) VALUES ('vsid', $1)")
                    .bind(enc(&key, &secret)?)
                    .execute(&mut *tx)
                    .await?;
                secret
            }
        };
        tx.commit().await?;
        let secret: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidBlob)?;
        Ok(Zeroizing::new(secret))
    }

    /// The VSID secret if the database holds one, and nothing drawn when it
    /// does not: a node of a server made of several never creates it (two
    /// nodes starting together would each draw their own).
    pub async fn stored_vsid_secret(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let key = server_secret_key(&self.master)?;
        let stored: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'vsid'")
                .fetch_optional(&self.pool)
                .await?;
        let Some(raw) = stored else {
            return Ok(None);
        };
        let secret = Zeroizing::new(dec(&key, &raw)?);
        let secret: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidBlob)?;
        Ok(Some(Zeroizing::new(secret)))
    }

    /// A secret the server keeps for its own certificate (ACME): `None` until
    /// the first one is stored. Encrypted in `server_secrets` like the VSID
    /// secret, and re-encrypted with it by a master key rotation.
    pub async fn acme_secret(&self, which: AcmeSecret) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let key = server_secret_key(&self.master)?;
        let stored: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = $1")
                .bind(which.name())
                .fetch_optional(&self.pool)
                .await?;
        stored
            .map(|raw| dec(&key, &raw).map(Zeroizing::new))
            .transpose()
    }

    /// Store (or replace) a secret of the server's certificate.
    pub async fn set_acme_secret(&self, which: AcmeSecret, value: &[u8]) -> Result<()> {
        let key = server_secret_key(&self.master)?;
        sqlx::query(
            "INSERT INTO server_secrets (name, value) VALUES ($1, $2) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        )
        .bind(which.name())
        .bind(enc(&key, value)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Delete keys retired before `before` (their grace period is over: every
    /// token they signed has expired). Returns how many were deleted.
    pub async fn prune_oidc_keys(&self, before: OffsetDateTime) -> Result<u64> {
        // RFC 3339 UTC timestamps written by this store compare correctly as
        // text: same format, same offset.
        let result =
            sqlx::query("DELETE FROM oidc_keys WHERE retired_at IS NOT NULL AND retired_at < $1")
                .bind(fmt_time(before)?)
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected())
    }

    pub async fn store_identity(&self, identity: &Identity) -> Result<()> {
        store_identity(&self.pool, &self.master, identity).await
    }

    /// One more identity for its account, within `identities_per_account`:
    /// [`Error::LimitReached`] when the account has that many already (or
    /// more, under a limit lowered since), and nothing is written.
    pub async fn add_identity(&self, identity: &Identity) -> Result<()> {
        let limit = self.limit(crate::Limit::IdentitiesPerAccount).await?;
        insert_identity(&self.pool, &self.master, identity, Some(limit)).await
    }

    /// One more passkey for its account, within `passkeys_per_account`:
    /// [`Error::LimitReached`] when the account has that many already, and
    /// nothing is written. One statement, like [`Self::add_identity`].
    pub async fn add_passkey(&self, cred: &Credential) -> Result<()> {
        let limit = self.limit(crate::Limit::PasskeysPerAccount).await?;
        let key = user_key(&self.master, &cred.user_id)?;
        let done = sqlx::query(
            "INSERT INTO webauthn_credentials (id, user_id, data) SELECT $1, $2, $3 \
             WHERE (SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = $4) < $5",
        )
        .bind(cred.id.to_string())
        .bind(cred.user_id.to_string())
        .bind(enc(&key, &cred.data)?)
        .bind(cred.user_id.to_string())
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(Error::LimitReached(crate::Limit::PasskeysPerAccount, limit));
        }
        Ok(())
    }

    /// Closes the connections to the database, waiting for them: the files
    /// of the database are then left as SQLite leaves them at its last
    /// close (no `-wal` file).
    pub async fn close(&self) {
        self.pool.close().await;
    }

    pub async fn fetch_identity(
        &self,
        account_id: Uuid,
        identity_id: Uuid,
    ) -> Result<Option<Identity>> {
        fetch_identity(&self.pool, &self.master, account_id, identity_id).await
    }

    pub async fn fetch_identities(&self, account_id: Uuid) -> Result<Vec<Identity>> {
        fetch_identities(&self.pool, &self.master, account_id).await
    }

    pub async fn update_identity(&self, identity: &Identity) -> Result<()> {
        update_identity(&self.pool, &self.master, identity).await
    }

    pub async fn delete_identity(&self, account_id: Uuid, identity_id: Uuid) -> Result<()> {
        delete_identity(&self.pool, account_id, identity_id).await
    }

    pub async fn fetch_user_by_username(
        &self,
        username: &str,
        server: &str,
    ) -> Result<Option<User>> {
        fetch_user_by_username(&self.pool, &self.master, username, server).await
    }

    /// Atomically INSERT a user **and** their first credential in a single
    /// transaction.
    ///
    /// This is the only correct entry point for the WebAuthn registration
    /// finish flow: if the credential write fails after the user write
    /// succeeds, the account would otherwise remain registered with no
    /// credentials — locking the user out (every login then fails with no
    /// credentials, every re-registration attempt collides on the unique
    /// username index). The transaction guarantees the two rows either both
    /// commit or both roll back.
    ///
    /// `link` is the link that allows this account to exist (a setup link, an
    /// invitation), when one is needed: it is spent in the same transaction,
    /// and [`Error::LinkSpent`] creates nothing. A setup link makes the
    /// account an administrator.
    pub async fn register_user_with_credential(
        &self,
        user: &User,
        cred: &Credential,
        link: Option<&str>,
    ) -> Result<()> {
        self.register_user_from(user, cred, link, None).await
    }

    /// As [`Self::register_user_with_credential`], for a sign-up from the
    /// client address `from`: counted, in the same transaction, against
    /// `sign_ups_per_ip_per_day`. [`Error::LimitReached`] creates nothing
    /// and spends no link.
    pub async fn register_user_from(
        &self,
        user: &User,
        cred: &Credential,
        link: Option<&str>,
        from: Option<&str>,
    ) -> Result<()> {
        // Defend against a mismatched credential reaching the transaction:
        // the credential's `data` is encrypted under `cred.user_id`'s per-user
        // key, so committing a `Credential` whose `user_id` differs from the
        // user being created would either (a) attach a credential decryptable
        // only under a third party's key to the new user, or (b) cause the
        // newly created user to have no credential at all while a different
        // existing user silently receives one — either outcome defeats the
        // atomicity this method exists to provide.
        if cred.user_id != user.id {
            return Err(Error::CredentialUserMismatch);
        }

        let u_key = user_key(&self.master, &user.id)?;
        let username_enc = enc(&u_key, user.username.as_bytes())?;
        let server_enc = enc(&u_key, user.server.as_bytes())?;
        let created_at = user
            .created_at
            .format(&Rfc3339)
            .map_err(|e| Error::Time(e.to_string()))?;
        let idx = username_index(&self.master, &user.username, &user.server)?;

        let cred_key = user_key(&self.master, &cred.user_id)?;
        let cred_data_enc = enc(&cred_key, &cred.data)?;

        let mut tx = self.begin_write().await?;

        sqlx::query(
            "INSERT INTO users (id, username, server, created_at, username_index) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(user.id.to_string())
        .bind(username_enc)
        .bind(server_enc)
        .bind(created_at)
        .bind(idx)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_unique)?;

        sqlx::query("INSERT INTO webauthn_credentials (id, user_id, data) VALUES ($1, $2, $3)")
            .bind(cred.id.to_string())
            .bind(cred.user_id.to_string())
            .bind(cred_data_enc)
            .execute(&mut *tx)
            .await?;

        // The link that allowed this account is spent with it, or neither
        // happens.
        if let Some(token) = link {
            match crate::admin::spend_link(&mut tx, token).await? {
                Some(LinkKind::Setup) => {
                    sqlx::query("UPDATE users SET admin = 1 WHERE id = $1")
                        .bind(user.id.to_string())
                        .execute(&mut *tx)
                        .await?;
                }
                Some(LinkKind::Invitation) => {}
                // A link that grants the role to an existing account does
                // not create one; a link that is unknown, expired or used
                // up creates nothing.
                Some(LinkKind::Admin) | None => return Err(Error::LinkSpent),
            }
        }
        if let Some(address) = from {
            crate::admin::count_sign_up(&mut tx, &self.master, address).await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Delete an account and everything recorded about it: its passkeys,
    /// its recovery code, its sessions, its identities with their attributes,
    /// the identity it presented to each relying party and what it shared
    /// there. Returns whether the account existed.
    ///
    /// Nothing is kept: no tombstone, no log of who it was.
    pub async fn delete_account(&self, account_id: Uuid) -> Result<bool> {
        let done = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(account_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    // -- Account recovery (spec `protocol.md` §7) -------------------------------------------

    /// Make `recovery_id`/`verifier` the account's recovery code, replacing
    /// any previous one. `last_used_at` is kept.
    pub async fn set_recovery_code(
        &self,
        user_id: Uuid,
        recovery_id: &[u8],
        verifier: &[u8],
    ) -> Result<()> {
        let key = user_key(&self.master, &user_id)?;
        sqlx::query(
            "INSERT INTO account_recovery (user_id, recovery_index, recovery_id, verifier, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT(user_id) DO UPDATE SET recovery_index = excluded.recovery_index, \
             recovery_id = excluded.recovery_id, verifier = excluded.verifier, \
             created_at = excluded.created_at",
        )
        .bind(user_id.to_string())
        .bind(recovery_index(&self.master, recovery_id)?)
        .bind(enc(&key, recovery_id)?)
        .bind(enc(&key, verifier)?)
        .bind(fmt_time(OffsetDateTime::now_utc())?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_unique)?;
        Ok(())
    }

    /// Whether the account has a usable code, and when one was last used.
    pub async fn recovery_status(&self, user_id: Uuid) -> Result<RecoveryStatus> {
        let row = sqlx::query(
            "SELECT created_at, used_at, CASE WHEN recovery_index IS NOT NULL THEN 1 ELSE 0 END AS usable \
             FROM account_recovery WHERE user_id = $1",
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(RecoveryStatus::default());
        };
        let parse = |s: Option<String>| {
            s.map(|s| OffsetDateTime::parse(&s, &Rfc3339).map_err(|e| Error::Time(e.to_string())))
                .transpose()
        };
        let usable = row.try_get::<i64, _>("usable")? != 0;
        Ok(RecoveryStatus {
            code_created_at: if usable {
                parse(row.try_get("created_at")?)?
            } else {
                None
            },
            last_used_at: parse(row.try_get("used_at")?)?,
        })
    }

    /// The account and stored verifier of a usable code with `recovery_id`.
    pub async fn find_recovery(&self, recovery_id: &[u8]) -> Result<Option<(Uuid, Vec<u8>)>> {
        let row =
            sqlx::query("SELECT user_id, verifier FROM account_recovery WHERE recovery_index = $1")
                .bind(recovery_index(&self.master, recovery_id)?)
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else { return Ok(None) };
        let user_id: Uuid = row.try_get::<String, _>("user_id")?.parse()?;
        let key = user_key(&self.master, &user_id)?;
        let verifier = dec(&key, &row.try_get::<Vec<u8>, _>("verifier")?)?;
        Ok(Some((user_id, verifier)))
    }

    /// Recover the account: store its new passkey and consume the code, in one
    /// transaction. `Ok(false)` (nothing written) when the code with
    /// `recovery_id` is no longer the account's usable code: used meanwhile,
    /// or replaced.
    pub async fn recover_with_credential(
        &self,
        recovery_id: &[u8],
        cred: &Credential,
    ) -> Result<bool> {
        let key = user_key(&self.master, &cred.user_id)?;
        let mut tx = self.begin_write().await?;
        let consumed = sqlx::query(
            "UPDATE account_recovery SET recovery_index = NULL, recovery_id = NULL, \
             verifier = NULL, used_at = $1 WHERE user_id = $2 AND recovery_index = $3",
        )
        .bind(fmt_time(OffsetDateTime::now_utc())?)
        .bind(cred.user_id.to_string())
        .bind(recovery_index(&self.master, recovery_id)?)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if consumed != 1 {
            return Ok(false);
        }
        sqlx::query("INSERT INTO webauthn_credentials (id, user_id, data) VALUES ($1, $2, $3)")
            .bind(cred.id.to_string())
            .bind(cred.user_id.to_string())
            .bind(enc(&key, &cred.data)?)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Re-encrypts everything stored under the master key with `new_master`,
    /// which then replaces this store's key.
    ///
    /// Covers the encrypted columns of `users` (and `username_index`, which is
    /// derived from the master key: an index computed under the old key would
    /// never match a lookup computed under the new one), `webauthn_credentials`,
    /// `identities`, `oidc_keys`, `server_secrets` and `account_recovery`
    /// (whose index, like `username_index`, is recomputed). `sessions` holds
    /// nothing encrypted.
    ///
    /// One transaction: any failure rolls the whole rotation back and leaves
    /// every row as it was under the old key.
    ///
    /// Nothing visible from outside changes: OIDC signing keys and the VSID
    /// secret are stored, so issued tokens stay valid and every VSID keeps its
    /// value.
    pub async fn rotate_master_key(&mut self, new_master: MasterKey) -> Result<()> {
        let mut tx = self.begin_write().await?;

        let user_rows = sqlx::query("SELECT id, username, server FROM users")
            .fetch_all(&mut *tx)
            .await?;
        for row in user_rows {
            let id_str: String = row.try_get("id")?;
            let id: Uuid = id_str.parse()?;
            let username_raw: Vec<u8> = row.try_get("username")?;
            let server_raw: Vec<u8> = row.try_get("server")?;

            let old_key = user_key(&self.master, &id)?;
            let username = dec(&old_key, &username_raw)?;
            let server = dec(&old_key, &server_raw)?;

            let new_key = user_key(&new_master, &id)?;
            let username_enc = enc(&new_key, &username)?;
            let server_enc = enc(&new_key, &server)?;

            let username_str = String::from_utf8(username)?;
            let server_str = String::from_utf8(server)?;
            let new_idx = username_index(&new_master, &username_str, &server_str)?;

            sqlx::query(
                "UPDATE users SET username = $1, server = $2, username_index = $3 WHERE id = $4",
            )
            .bind(username_enc)
            .bind(server_enc)
            .bind(new_idx)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        }

        let cred_rows = sqlx::query("SELECT id, user_id, data, label FROM webauthn_credentials")
            .fetch_all(&mut *tx)
            .await?;
        for row in cred_rows {
            let cred_id: String = row.try_get("id")?;
            let user_id_str: String = row.try_get("user_id")?;
            let user_id: Uuid = user_id_str.parse()?;
            let data_raw: Vec<u8> = row.try_get("data")?;

            let old_key = user_key(&self.master, &user_id)?;
            let data = dec(&old_key, &data_raw)?;

            let new_key = user_key(&new_master, &user_id)?;
            let data_enc = enc(&new_key, &data)?;
            let label_enc = row
                .try_get::<Option<Vec<u8>>, _>("label")?
                .map(|raw| dec(&old_key, &raw).and_then(|plain| enc(&new_key, &plain)))
                .transpose()?;

            sqlx::query("UPDATE webauthn_credentials SET data = $1, label = $2 WHERE id = $3")
                .bind(data_enc)
                .bind(label_enc)
                .bind(cred_id)
                .execute(&mut *tx)
                .await?;
        }

        let identity_rows =
            sqlx::query("SELECT id, account_id, name, description, attributes FROM identities")
                .fetch_all(&mut *tx)
                .await?;
        for row in identity_rows {
            let id: String = row.try_get("id")?;
            let account_id: Uuid = row.try_get::<String, _>("account_id")?.parse()?;
            let old_key = user_key(&self.master, &account_id)?;
            let new_key = user_key(&new_master, &account_id)?;

            let name = enc(
                &new_key,
                &dec(&old_key, &row.try_get::<Vec<u8>, _>("name")?)?,
            )?;
            let description = row
                .try_get::<Option<Vec<u8>>, _>("description")?
                .map(|raw| dec(&old_key, &raw).and_then(|plain| enc(&new_key, &plain)))
                .transpose()?;

            let attributes = row
                .try_get::<Option<Vec<u8>>, _>("attributes")?
                .map(|raw| {
                    dec(&old_key, &raw).and_then(|plain| enc(&new_key, &Zeroizing::new(plain)))
                })
                .transpose()?;

            sqlx::query(
                "UPDATE identities SET name = $1, description = $2, attributes = $3 WHERE id = $4",
            )
            .bind(name)
            .bind(description)
            .bind(attributes)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }

        let grant_rows = sqlx::query(
            "SELECT g.identity_id, g.client_id, g.decisions, i.account_id \
             FROM grants g JOIN identities i ON i.id = g.identity_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in grant_rows {
            let identity_id: String = row.try_get("identity_id")?;
            let client_id: String = row.try_get("client_id")?;
            let account_id: Uuid = row.try_get::<String, _>("account_id")?.parse()?;
            let old_key = user_key(&self.master, &account_id)?;
            let new_key = user_key(&new_master, &account_id)?;
            let decisions =
                Zeroizing::new(dec(&old_key, &row.try_get::<Vec<u8>, _>("decisions")?)?);
            sqlx::query(
                "UPDATE grants SET decisions = $1 WHERE identity_id = $2 AND client_id = $3",
            )
            .bind(enc(&new_key, &decisions)?)
            .bind(identity_id)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        }

        let oidc_rows = sqlx::query("SELECT kid, seed FROM oidc_keys")
            .fetch_all(&mut *tx)
            .await?;
        let old_oidc = oidc_seed_key(&self.master)?;
        let new_oidc = oidc_seed_key(&new_master)?;
        for row in oidc_rows {
            let kid: String = row.try_get("kid")?;
            let seed = Zeroizing::new(dec(&old_oidc, &row.try_get::<Vec<u8>, _>("seed")?)?);
            sqlx::query("UPDATE oidc_keys SET seed = $1 WHERE kid = $2")
                .bind(enc(&new_oidc, &seed)?)
                .bind(kid)
                .execute(&mut *tx)
                .await?;
        }

        let secret_rows = sqlx::query("SELECT name, value FROM server_secrets")
            .fetch_all(&mut *tx)
            .await?;
        let old_secrets = server_secret_key(&self.master)?;
        let new_secrets = server_secret_key(&new_master)?;
        for row in secret_rows {
            let name: String = row.try_get("name")?;
            let value = Zeroizing::new(dec(&old_secrets, &row.try_get::<Vec<u8>, _>("value")?)?);
            sqlx::query("UPDATE server_secrets SET value = $1 WHERE name = $2")
                .bind(enc(&new_secrets, &value)?)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }

        let log_rows = sqlx::query("SELECT id, entry FROM admin_log")
            .fetch_all(&mut *tx)
            .await?;
        for row in log_rows {
            let id: i64 = row.try_get("id")?;
            let entry = Zeroizing::new(dec(&old_secrets, &row.try_get::<Vec<u8>, _>("entry")?)?);
            sqlx::query("UPDATE admin_log SET entry = $1 WHERE id = $2")
                .bind(enc(&new_secrets, &entry)?)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }

        let recovery_rows = sqlx::query(
            "SELECT user_id, recovery_id, verifier FROM account_recovery \
             WHERE recovery_index IS NOT NULL",
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in recovery_rows {
            let user_id_str: String = row.try_get("user_id")?;
            let user_id: Uuid = user_id_str.parse()?;
            let old_key = user_key(&self.master, &user_id)?;
            let new_key = user_key(&new_master, &user_id)?;
            let recovery_id = dec(&old_key, &row.try_get::<Vec<u8>, _>("recovery_id")?)?;
            let verifier = dec(&old_key, &row.try_get::<Vec<u8>, _>("verifier")?)?;
            sqlx::query(
                "UPDATE account_recovery SET recovery_index = $1, recovery_id = $2, verifier = $3 \
                 WHERE user_id = $4",
            )
            .bind(recovery_index(&new_master, &recovery_id)?)
            .bind(enc(&new_key, &recovery_id)?)
            .bind(enc(&new_key, &verifier)?)
            .bind(user_id_str)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        self.master = new_master;
        Ok(())
    }

    // -- Account sessions (spec `protocol.md` §5) -----------------------------------------

    /// Open a session for `account_id`: returns the token for the cookie
    /// (base64url of 32 random bytes). Only its hash is stored. The session
    /// ends after `idle` without use, and after `lifetime` in any case.
    /// Expired sessions are pruned on the way.
    pub async fn create_session(
        &self,
        account_id: Uuid,
        idle: std::time::Duration,
        lifetime: std::time::Duration,
    ) -> Result<Zeroizing<String>> {
        let raw = Zeroizing::new(helpers4::random::random_bytes(32)?);
        let token = Zeroizing::new(base64_url(&raw));
        let now = now_unix();
        let expires_at = now + lifetime.as_secs() as i64;
        let idle_expires_at = (now + idle.as_secs() as i64).min(expires_at);
        // One transaction, one commit: the three writes of a sign-in wait
        // for the disk once, not three times.
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= $1 OR idle_expires_at <= $1")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO sessions \
             (token_hash, account_id, created_at, idle_expires_at, expires_at, confirmed_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(session_hash(&token))
        .bind(account_id.to_string())
        .bind(now)
        .bind(idle_expires_at)
        .bind(expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        // A passkey just opened a session: that is the account's last sign-in.
        sqlx::query("UPDATE users SET last_sign_in_at = $1 WHERE id = $2")
            .bind(now)
            .bind(account_id.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(token)
    }

    /// The live session behind `token`, its idle deadline pushed back by
    /// `idle` (never past its absolute end). `None` when unknown or expired.
    pub async fn use_session(
        &self,
        token: &str,
        idle: std::time::Duration,
    ) -> Result<Option<SessionInfo>> {
        let now = now_unix();
        let row = sqlx::query(
            "UPDATE sessions SET idle_expires_at = CASE WHEN $1 + $2 < expires_at THEN $1 + $2 ELSE expires_at END \
             WHERE token_hash = $3 AND idle_expires_at > $1 AND expires_at > $1 \
             RETURNING account_id, created_at, idle_expires_at, expires_at, confirmed_at",
        )
        .bind(now)
        .bind(idle.as_secs() as i64)
        .bind(session_hash(token))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(SessionInfo {
            account_id: row.try_get::<String, _>("account_id")?.parse()?,
            created_at: row.try_get("created_at")?,
            idle_expires_at: row.try_get("idle_expires_at")?,
            expires_at: row.try_get("expires_at")?,
            confirmed_at: row
                .try_get::<Option<i64>, _>("confirmed_at")?
                .unwrap_or(row.try_get("created_at")?),
        }))
    }

    /// Record that a passkey ceremony was just done in the session behind
    /// `token`. Returns whether the session exists.
    pub async fn confirm_session(&self, token: &str) -> Result<bool> {
        let done = sqlx::query("UPDATE sessions SET confirmed_at = $1 WHERE token_hash = $2")
            .bind(now_unix())
            .bind(session_hash(token))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// End the session behind `token` (sign out). Unknown tokens are ignored.
    pub async fn delete_session(&self, token: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(session_hash(token))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // -- Relying parties (spec `protocol.md` §6) ------------------------------------------

    /// Register a relying party. Returns it with its secret when
    /// `confidential`: 32 random bytes in base64url, of which only the hash is
    /// stored, so this is the one time the secret can be read.
    ///
    /// It may ask for no attribute until
    /// [`set_client_attributes`](Self::set_client_attributes) says which.
    pub async fn create_client(
        &self,
        name: &str,
        redirect_uris: &[String],
        confidential: bool,
    ) -> Result<(Client, Option<Zeroizing<String>>)> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(Error::InvalidClient(
                "the name must have 1 to 100 characters, none of them a control character",
            ));
        }
        if redirect_uris.is_empty() {
            return Err(Error::InvalidClient(
                "at least one redirect URI is required",
            ));
        }
        for uri in redirect_uris {
            validate_redirect_uri(uri)?;
        }
        let secret = if confidential {
            let raw = Zeroizing::new(helpers4::random::random_bytes(32)?);
            Some(Zeroizing::new(base64_url(&raw)))
        } else {
            None
        };
        let client = Client {
            client_id: Uuid::new_v4().to_string(),
            name: name.to_owned(),
            redirect_uris: redirect_uris.to_vec(),
            confidential,
            attributes: BTreeMap::new(),
            created_at: now_unix(),
            document: None,
            multi_identity: false,
            manage_uri: None,
        };
        sqlx::query(
            "INSERT INTO clients (client_id, name, redirect_uris, secret_hash, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&client.client_id)
        .bind(&client.name)
        .bind(serde_json::to_string(&client.redirect_uris).map_err(|_| Error::InvalidBlob)?)
        .bind(secret.as_ref().map(|s| session_hash(s)))
        .bind(client.created_at)
        .execute(&self.pool)
        .await?;
        Ok((client, secret))
    }

    /// The relying party registered as `client_id`, if any.
    pub async fn fetch_client(&self, client_id: &str) -> Result<Option<Client>> {
        let row = sqlx::query(
            "SELECT client_id, name, redirect_uris, CASE WHEN secret_hash IS NOT NULL THEN 1 ELSE 0 END AS confidential, \
             attributes, created_at, document, multi_identity, manage_uri \
             FROM clients WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| client_from_row(&r)).transpose()
    }

    /// Every registered relying party, oldest first.
    pub async fn list_clients(&self) -> Result<Vec<Client>> {
        sqlx::query(
            "SELECT client_id, name, redirect_uris, CASE WHEN secret_hash IS NOT NULL THEN 1 ELSE 0 END AS confidential, \
             attributes, created_at, document, multi_identity, manage_uri \
             FROM clients ORDER BY created_at, client_id",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(client_from_row)
        .collect()
    }

    /// Say which attributes a relying party may ask for, and which of them
    /// it requires: this replaces what it could ask before. Returns whether
    /// the relying party exists.
    ///
    /// What people already accepted to share stays recorded. An attribute
    /// taken away here is no longer sent, because it can no longer be asked.
    pub async fn set_client_attributes(
        &self,
        client_id: &str,
        attributes: &BTreeMap<Attribute, Need>,
    ) -> Result<bool> {
        let done = sqlx::query("UPDATE clients SET attributes = $1 WHERE client_id = $2")
            .bind(serde_json::to_string(attributes).map_err(|_| Error::InvalidBlob)?)
            .bind(client_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Remove a relying party, the identity choices made for it and what was
    /// recorded as shared with it. Returns whether it existed.
    pub async fn delete_client(&self, client_id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM clients WHERE client_id = $1")
            .bind(client_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Keep the latest valid document of a client that describes itself
    /// (protocol.md §6): created at its first use, replaced at each read.
    /// What people chose and shared for it stays. A `client_id` that is a
    /// registered client's is left alone (it cannot be a URL, but the store
    /// does not rely on that).
    pub async fn save_described_client(&self, client: &Client) -> Result<()> {
        let Some(document) = &client.document else {
            return Err(Error::InvalidClient(
                "a described client needs its document",
            ));
        };
        sqlx::query(
            "INSERT INTO clients (client_id, name, redirect_uris, secret_hash, created_at, \
             attributes, document, multi_identity, manage_uri) \
             VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8) \
             ON CONFLICT (client_id) DO UPDATE SET name = excluded.name, \
             redirect_uris = excluded.redirect_uris, attributes = excluded.attributes, \
             document = excluded.document, multi_identity = excluded.multi_identity, \
             manage_uri = excluded.manage_uri WHERE clients.document IS NOT NULL",
        )
        .bind(&client.client_id)
        .bind(&client.name)
        .bind(serde_json::to_string(&client.redirect_uris).map_err(|_| Error::InvalidBlob)?)
        .bind(client.created_at)
        .bind(serde_json::to_string(&client.attributes).map_err(|_| Error::InvalidBlob)?)
        .bind(serde_json::to_string(document).map_err(|_| Error::InvalidBlob)?)
        .bind(i64::from(client.multi_identity))
        .bind(client.manage_uri.as_deref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Say whether a registered client is a multi-identity service, and
    /// where its settings are. Returns whether it exists. A client that
    /// describes itself says it in its document.
    pub async fn set_client_multi_identity(
        &self,
        client_id: &str,
        multi_identity: bool,
        manage_uri: Option<&str>,
    ) -> Result<bool> {
        if let Some(uri) = manage_uri {
            let url = url::Url::parse(uri)
                .map_err(|_| Error::InvalidClient("the settings address must be a URL"))?;
            if url.scheme() != "https" {
                return Err(Error::InvalidClient("the settings address must use https"));
            }
        }
        let done = sqlx::query(
            "UPDATE clients SET multi_identity = $1, manage_uri = $2 \
             WHERE client_id = $3 AND document IS NULL",
        )
        .bind(i64::from(multi_identity))
        .bind(manage_uri)
        .bind(client_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Which clients that describe themselves are accepted. `open` until the
    /// operator says otherwise.
    pub async fn client_policy(&self) -> Result<ClientPolicy> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE name = 'clients'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(value
            .as_deref()
            .and_then(ClientPolicy::parse)
            .unwrap_or(ClientPolicy::Open))
    }

    pub async fn set_client_policy(&self, policy: ClientPolicy) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (name, value) VALUES ('clients', $1) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        )
        .bind(policy.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The attributes a client that describes itself may ask for, whatever
    /// its document says: the operator's cap. Every attribute until the
    /// operator says otherwise.
    pub async fn described_attributes(&self) -> Result<BTreeSet<Attribute>> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE name = 'described_attributes'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(match value {
            Some(json) => serde_json::from_str(&json).map_err(|_| Error::InvalidBlob)?,
            None => Attribute::ALL.into_iter().collect(),
        })
    }

    pub async fn set_described_attributes(&self, attributes: &BTreeSet<Attribute>) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (name, value) VALUES ('described_attributes', $1) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        )
        .bind(serde_json::to_string(attributes).map_err(|_| Error::InvalidBlob)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The operator's list `client_id` is on, if any.
    pub async fn client_list(&self, client_id: &str) -> Result<Option<ClientList>> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT list FROM client_lists WHERE client_id = $1")
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(value.as_deref().and_then(ClientList::parse))
    }

    /// Put `client_id` on a list (it leaves the other one), or on none.
    /// Returns whether something changed.
    pub async fn set_client_list(&self, client_id: &str, list: Option<ClientList>) -> Result<bool> {
        let done =
            match list {
                Some(list) => sqlx::query(
                    "INSERT INTO client_lists (client_id, list, created_at) VALUES ($1, $2, $3) \
                     ON CONFLICT (client_id) DO UPDATE SET list = excluded.list, \
                     created_at = excluded.created_at WHERE client_lists.list != excluded.list",
                )
                .bind(client_id)
                .bind(list.as_str())
                .bind(now_unix())
                .execute(&self.pool)
                .await?,
                None => {
                    sqlx::query("DELETE FROM client_lists WHERE client_id = $1")
                        .bind(client_id)
                        .execute(&self.pool)
                        .await?
                }
            };
        Ok(done.rows_affected() > 0)
    }

    /// Both lists, by `client_id`.
    pub async fn client_lists(&self) -> Result<Vec<(String, ClientList)>> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT client_id, list FROM client_lists ORDER BY list, client_id")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, list)| ClientList::parse(&list).map(|list| (id, list)))
            .collect())
    }

    /// Whether `secret` is the secret of confidential client `client_id`.
    /// `false` for an unknown client and for a public one.
    pub async fn verify_client_secret(&self, client_id: &str, secret: &str) -> Result<bool> {
        let stored: Option<Option<String>> =
            sqlx::query_scalar("SELECT secret_hash FROM clients WHERE client_id = $1")
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(Some(stored)) = stored else {
            return Ok(false);
        };
        Ok(helpers4::bytes::constant_time_eq(
            stored.as_bytes(),
            session_hash(secret).as_bytes(),
        ))
    }

    /// The identity `account_id` last presented to `client_id`, if it still
    /// exists.
    pub async fn chosen_identity(&self, account_id: Uuid, client_id: &str) -> Result<Option<Uuid>> {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT identity_id FROM client_identities WHERE account_id = $1 AND client_id = $2",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        id.map(|s| s.parse().map_err(Error::from)).transpose()
    }

    /// Remember that `account_id` presents `identity_id` to `client_id`.
    /// [`Error::NotFound`] when the identity is not one of this account's.
    pub async fn set_chosen_identity(
        &self,
        account_id: Uuid,
        client_id: &str,
        identity_id: Uuid,
    ) -> Result<()> {
        let done = sqlx::query(
            "INSERT INTO client_identities (account_id, client_id, identity_id, updated_at) \
             SELECT $1, $2, $3, $4 WHERE EXISTS \
               (SELECT 1 FROM identities WHERE id = $3 AND account_id = $1) \
             ON CONFLICT (account_id, client_id) DO UPDATE SET \
               identity_id = excluded.identity_id, updated_at = excluded.updated_at",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .bind(identity_id.to_string())
        .bind(now_unix())
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    // -- Grants: what an identity gave a relying party --------------------------

    /// What each identity of `account_id` gave `client_id`.
    pub async fn grants_for_client(&self, account_id: Uuid, client_id: &str) -> Result<Vec<Grant>> {
        let key = user_key(&self.master, &account_id)?;
        sqlx::query(
            "SELECT g.identity_id, g.client_id, g.decisions, g.created_at, g.last_used_at \
             FROM grants g JOIN identities i ON i.id = g.identity_id \
             WHERE i.account_id = $1 AND g.client_id = $2",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| grant_from_row(&key, row))
        .collect()
    }

    /// What `identity_id` gave each relying party, with the name each one is
    /// registered under, the latest first. Empty when the identity is not
    /// one of `account_id`'s.
    pub async fn grants_of_identity(
        &self,
        account_id: Uuid,
        identity_id: Uuid,
    ) -> Result<Vec<(Grant, String)>> {
        let key = user_key(&self.master, &account_id)?;
        sqlx::query(
            "SELECT g.identity_id, g.client_id, g.decisions, g.created_at, g.last_used_at, \
             c.name FROM grants g \
             JOIN identities i ON i.id = g.identity_id \
             JOIN clients c ON c.client_id = g.client_id \
             WHERE i.account_id = $1 AND g.identity_id = $2 \
             ORDER BY g.last_used_at DESC, g.client_id",
        )
        .bind(account_id.to_string())
        .bind(identity_id.to_string())
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| Ok((grant_from_row(&key, row)?, row.try_get("name")?)))
        .collect()
    }

    /// Record a sign-in of `identity_id` at `client_id`, and what the person
    /// just decided: for each attribute of `decided`, the value they accept
    /// to share, or `None` when they refuse. Decisions about other
    /// attributes are kept. A value accepted again keeps the date it was
    /// first accepted at.
    ///
    /// Returns the grant as it now stands. [`Error::NotFound`] when the
    /// identity is not one of `account_id`'s.
    pub async fn record_grant(
        &self,
        account_id: Uuid,
        identity_id: Uuid,
        client_id: &str,
        decided: &BTreeMap<Attribute, Option<String>>,
    ) -> Result<Grant> {
        let key = user_key(&self.master, &account_id)?;
        let now = now_unix();
        let mut tx = self.begin_write().await?;

        let owned: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM identities WHERE id = $1 AND account_id = $2")
                .bind(identity_id.to_string())
                .bind(account_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        if owned.is_none() {
            return Err(Error::NotFound);
        }

        let row = sqlx::query(
            "SELECT identity_id, client_id, decisions, created_at, last_used_at FROM grants \
             WHERE identity_id = $1 AND client_id = $2",
        )
        .bind(identity_id.to_string())
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut grant = match row {
            Some(row) => grant_from_row(&key, &row)?,
            None => Grant {
                identity_id,
                client_id: client_id.to_owned(),
                decisions: BTreeMap::new(),
                created_at: now,
                last_used_at: now,
            },
        };
        grant.last_used_at = now;
        for (attribute, value) in decided {
            let unchanged = value.is_some() && grant.shared(*attribute) == value.as_deref();
            if !unchanged {
                grant.decisions.insert(
                    *attribute,
                    Decision {
                        value: value.clone(),
                        at: now,
                    },
                );
            }
        }

        sqlx::query(
            "INSERT INTO grants (identity_id, client_id, decisions, created_at, last_used_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (identity_id, client_id) DO UPDATE SET \
               decisions = excluded.decisions, last_used_at = excluded.last_used_at",
        )
        .bind(identity_id.to_string())
        .bind(client_id)
        .bind(enc_json(&key, &grant.decisions)?)
        .bind(grant.created_at)
        .bind(grant.last_used_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(grant)
    }

    /// Withdraw what `identity_id` gave `client_id`.
    ///
    /// With an `attribute`, the decision about that one is forgotten: it is
    /// no longer sent, and the person is asked again the next time the
    /// relying party asks for it. Without, everything recorded for the
    /// relying party is removed, and the identity is no longer the one
    /// offered first there.
    ///
    /// This stops what the server sends from now on. It takes nothing back
    /// from the relying party. [`Error::NotFound`] when nothing is recorded,
    /// or when the identity is not one of `account_id`'s.
    pub async fn withdraw_grant(
        &self,
        account_id: Uuid,
        identity_id: Uuid,
        client_id: &str,
        attribute: Option<Attribute>,
    ) -> Result<()> {
        let key = user_key(&self.master, &account_id)?;
        let mut tx = self.begin_write().await?;
        let row = sqlx::query(
            "SELECT g.identity_id, g.client_id, g.decisions, g.created_at, g.last_used_at \
             FROM grants g JOIN identities i ON i.id = g.identity_id \
             WHERE i.account_id = $1 AND g.identity_id = $2 AND g.client_id = $3",
        )
        .bind(account_id.to_string())
        .bind(identity_id.to_string())
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;

        match attribute {
            Some(attribute) => {
                let mut grant = grant_from_row(&key, &row)?;
                if grant.decisions.remove(&attribute).is_none() {
                    return Err(Error::NotFound);
                }
                sqlx::query(
                    "UPDATE grants SET decisions = $1 WHERE identity_id = $2 AND client_id = $3",
                )
                .bind(enc_json(&key, &grant.decisions)?)
                .bind(identity_id.to_string())
                .bind(client_id)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM grants WHERE identity_id = $1 AND client_id = $2")
                    .bind(identity_id.to_string())
                    .bind(client_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "DELETE FROM client_identities \
                     WHERE account_id = $1 AND client_id = $2 AND identity_id = $3",
                )
                .bind(account_id.to_string())
                .bind(client_id)
                .bind(identity_id.to_string())
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }
}

fn grant_from_row(key: &[u8; 32], row: &sqlx::any::AnyRow) -> Result<Grant> {
    Ok(Grant {
        identity_id: row.try_get::<String, _>("identity_id")?.parse()?,
        client_id: row.try_get("client_id")?,
        decisions: dec_json(key, &row.try_get::<Vec<u8>, _>("decisions")?)?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

fn client_from_row(row: &sqlx::any::AnyRow) -> Result<Client> {
    let uris: String = row.try_get("redirect_uris")?;
    Ok(Client {
        client_id: row.try_get("client_id")?,
        name: row.try_get("name")?,
        redirect_uris: serde_json::from_str(&uris).map_err(|_| Error::InvalidBlob)?,
        confidential: row.try_get::<i64, _>("confidential")? != 0,
        attributes: serde_json::from_str(&row.try_get::<String, _>("attributes")?)
            .map_err(|_| Error::InvalidBlob)?,
        created_at: row.try_get("created_at")?,
        document: row
            .try_get::<Option<String>, _>("document")?
            .map(|document| serde_json::from_str(&document).map_err(|_| Error::InvalidBlob))
            .transpose()?,
        multi_identity: row.try_get::<i64, _>("multi_identity")? != 0,
        manage_uri: row.try_get("manage_uri")?,
    })
}

/// A redirect URI is an absolute `https` URL without fragment. Plain `http`
/// is accepted for the loopback host only, where a development site runs.
fn validate_redirect_uri(uri: &str) -> Result<()> {
    let url = url::Url::parse(uri)
        .map_err(|_| Error::InvalidClient("a redirect URI must be an absolute URL"))?;
    if url.fragment().is_some() {
        return Err(Error::InvalidClient(
            "a redirect URI must not have a fragment",
        ));
    }
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(Error::InvalidClient(
            "a redirect URI must use https (http is accepted for localhost only)",
        )),
    }
}

/// A live account session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub account_id: Uuid,
    /// Unix time of the passkey ceremony that opened the session.
    pub created_at: i64,
    /// Unix time the session ends if unused.
    pub idle_expires_at: i64,
    /// Unix time the session ends in any case.
    pub expires_at: i64,
    /// Unix time of the latest passkey ceremony done in this session: the
    /// one that opened it, or a confirmation since.
    pub confirmed_at: i64,
}

/// SHA3-256 of a session token, hex. The token has 256 random bits: a plain
/// hash is enough, a database dump gives no usable session.
pub(crate) fn session_hash(token: &str) -> String {
    use sha3::{Digest, Sha3_256};
    helpers4::hex::encode(&Sha3_256::digest(token.as_bytes()))
}

pub(crate) fn base64_url(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use brigid_crypto::MasterKey;
    use time::OffsetDateTime;
    use uuid::Uuid;

    fn master() -> MasterKey {
        MasterKey::from_hex(&"ab".repeat(32)).unwrap()
    }

    /// A database in a file is in WAL mode, and concurrent writers do not
    /// fail on each other: in rollback-journal mode some of these waited out
    /// the busy timeout and got "database is locked".
    #[tokio::test]
    async fn a_file_database_is_in_wal_mode_and_takes_concurrent_writes() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite:{}", dir.path().join("b.db").display());
        let store = std::sync::Arc::new(EncryptedStore::new(&url, master()).await.unwrap());
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(mode, "wal");

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let store = std::sync::Arc::clone(&store);
            set.spawn(async move {
                let user = User {
                    id: Uuid::new_v4(),
                    username: format!("u{}", Uuid::new_v4().simple()),
                    server: "localhost".into(),
                    created_at: OffsetDateTime::now_utc(),
                };
                store.store_user(&user).await?;
                store.fetch_user(user.id).await
            });
        }
        while let Some(r) = set.join_next().await {
            assert!(r.unwrap().unwrap().is_some());
        }
        drop(store);
        // Opened again, it is still in WAL mode: the mode is in the file.
        let again = EncryptedStore::new(&url, master()).await.unwrap();
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&again.pool)
            .await
            .unwrap();
        assert_eq!(mode, "wal");
    }

    /// The schema is the one thing written twice. The second writing is
    /// held to the first: same files, same text but for three type names.
    #[test]
    fn the_postgresql_schema_is_the_sqlite_one_with_three_type_names_changed() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let names = |dir: &str| {
            let mut names: Vec<String> = std::fs::read_dir(root.join(dir))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let migrations = names("migrations");
        assert_eq!(migrations, names("migrations-postgres"));
        for name in migrations {
            let sqlite = std::fs::read_to_string(root.join("migrations").join(&name)).unwrap();
            let postgres =
                std::fs::read_to_string(root.join("migrations-postgres").join(&name)).unwrap();
            assert_eq!(postgres, crate::for_postgres(&sqlite), "{name}");
        }
    }

    /// The pool of a store on an empty database (`crate::testing::url`).
    async fn test_pool() -> AnyPool {
        EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap()
            .pool
    }

    fn sample_user() -> User {
        User {
            id: Uuid::new_v4(),
            username: "alice".to_string(),
            server: "example.com".to_string(),
            created_at: OffsetDateTime::now_utc(),
        }
    }

    #[tokio::test]
    async fn store_and_fetch_user() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        let id = user.id;

        store_user(&pool, &master, &user).await.unwrap();
        let fetched = fetch_user(&pool, &master, id).await.unwrap().unwrap();

        assert_eq!(fetched.id, id);
        assert_eq!(fetched.username, "alice");
        assert_eq!(fetched.server, "example.com");
        Ok(())
    }

    #[tokio::test]
    async fn fetch_missing_user_returns_none() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let result = fetch_user(&pool, &master(), Uuid::new_v4()).await.unwrap();
        assert!(result.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn store_and_fetch_credential() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        let user_id = user.id;
        store_user(&pool, &master, &user).await.unwrap();

        let cred = Credential {
            id: Uuid::new_v4(),
            user_id,
            data: b"webauthn-credential-bytes".to_vec(),
        };
        store_credential(&pool, &master, &cred).await.unwrap();

        let fetched = fetch_credentials(&pool, &master, user_id).await.unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].data, b"webauthn-credential-bytes");
        Ok(())
    }

    /// A raw SQLite dump must not expose readable secrets.
    #[tokio::test]
    async fn dump_contains_no_plaintext() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();

        let rows = sqlx::query("SELECT username, server FROM users")
            .fetch_all(&pool)
            .await?;
        assert!(!rows.is_empty());

        let row = &rows[0];
        let username_raw: Vec<u8> = row.try_get(0)?;
        let server_raw: Vec<u8> = row.try_get(1)?;

        // Stored bytes must differ from the plaintext UTF-8 representation.
        assert_ne!(username_raw, b"alice", "username stored in plaintext");
        assert_ne!(server_raw, b"example.com", "server stored in plaintext");
        // And must not contain the plaintext as a readable substring.
        assert!(
            !String::from_utf8_lossy(&username_raw).contains("alice"),
            "username readable in dump"
        );
        Ok(())
    }

    fn sample_identity(account_id: Uuid) -> Identity {
        let id = Uuid::new_v4();
        let now = OffsetDateTime::now_utc();
        Identity {
            id,
            account_id,
            name: "Secret Persona".to_string(),
            logo: "icon:ph:rocket-launch".to_string(),
            color: "amber".into(),
            description: Some("only my friends know".to_string()),
            attributes: Attributes::from([
                (Attribute::GivenName, "Hypatia".to_string()),
                (Attribute::Email, "hypatia@private.example".to_string()),
            ]),
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn identity_roundtrip_and_listing() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();

        let a = sample_identity(user.id);
        let mut b = sample_identity(user.id);
        b.description = None;
        store_identity(&pool, &master, &a).await.unwrap();
        store_identity(&pool, &master, &b).await.unwrap();

        let got = fetch_identity(&pool, &master, user.id, a.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.name, "Secret Persona");
        assert_eq!(got.logo, "icon:ph:rocket-launch");
        assert_eq!(got.description.as_deref(), Some("only my friends know"));
        assert!(
            fetch_identity(&pool, &master, user.id, b.id)
                .await
                .unwrap()
                .unwrap()
                .description
                .is_none()
        );
        assert_eq!(
            fetch_identities(&pool, &master, user.id)
                .await
                .unwrap()
                .len(),
            2
        );
        Ok(())
    }

    /// An identity is only reachable through its own account.
    #[tokio::test]
    async fn identity_is_scoped_to_its_account() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let owner = sample_user();
        let mut other = sample_user();
        other.username = "bob".to_string();
        store_user(&pool, &master, &owner).await.unwrap();
        store_user(&pool, &master, &other).await.unwrap();

        let ident = sample_identity(owner.id);
        store_identity(&pool, &master, &ident).await.unwrap();

        assert!(
            fetch_identity(&pool, &master, other.id, ident.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            fetch_identities(&pool, &master, other.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            delete_identity(&pool, other.id, ident.id).await,
            Err(Error::NotFound)
        ));
        let mut hijack = ident.clone();
        hijack.account_id = other.id;
        assert!(matches!(
            update_identity(&pool, &master, &hijack).await,
            Err(Error::NotFound)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn update_changes_display_fields() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();
        let mut ident = sample_identity(user.id);
        store_identity(&pool, &master, &ident).await.unwrap();

        ident.name = "  Renamed ".to_string();
        ident.logo = "icon:ph:github-logo".to_string();
        ident.description = None;
        update_identity(&pool, &master, &ident).await.unwrap();

        let got = fetch_identity(&pool, &master, user.id, ident.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.name, "Renamed");
        assert_eq!(got.logo, "icon:ph:github-logo");
        assert!(got.description.is_none());
        assert!(got.updated_at >= got.created_at);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_identity_is_rejected_before_any_write() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();

        let mut no_name = sample_identity(user.id);
        no_name.name = "  ".to_string();
        let mut bad_logo = sample_identity(user.id);
        bad_logo.logo = "https://example.com/x.png".to_string();
        for bad in [no_name, bad_logo] {
            assert!(matches!(
                store_identity(&pool, &master, &bad).await,
                Err(Error::InvalidIdentity(_))
            ));
        }
        assert!(
            fetch_identities(&pool, &master, user.id)
                .await
                .unwrap()
                .is_empty()
        );
        Ok(())
    }

    /// A raw dump must not expose the name, the DID or the description.
    #[tokio::test]
    async fn identity_dump_contains_no_plaintext() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();
        store_identity(&pool, &master, &sample_identity(user.id))
            .await
            .unwrap();

        let row = sqlx::query("SELECT name, description FROM identities")
            .fetch_one(&pool)
            .await?;
        for (col, needle) in [(0, "Persona"), (1, "friends")] {
            let raw: Vec<u8> = row.try_get(col)?;
            assert!(
                !String::from_utf8_lossy(&raw).contains(needle),
                "column {col} readable in dump"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn identities_follow_their_account_on_delete() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();
        store_identity(&pool, &master, &sample_identity(user.id))
            .await
            .unwrap();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user.id.to_string())
            .execute(&pool)
            .await?;
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM identities")
            .fetch_one(&pool)
            .await?;
        assert_eq!(left, 0);
        Ok(())
    }

    #[tokio::test]
    async fn credential_labels_are_encrypted_and_scoped() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();
        let cred = Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            data: b"x".to_vec(),
        };
        store_credential(&pool, &master, &cred).await.unwrap();

        assert!(
            fetch_credential_labels(&pool, &master, user.id)
                .await
                .unwrap()
                .is_empty()
        );
        set_credential_label(&pool, &master, user.id, cred.id, "  Pixel 9 ")
            .await
            .unwrap();
        let labels = fetch_credential_labels(&pool, &master, user.id)
            .await
            .unwrap();
        assert_eq!(labels.get(&cred.id).map(String::as_str), Some("Pixel 9"));

        let raw: Vec<u8> = sqlx::query_scalar("SELECT label FROM webauthn_credentials")
            .fetch_one(&pool)
            .await?;
        assert!(!String::from_utf8_lossy(&raw).contains("Pixel"));

        assert!(matches!(
            set_credential_label(&pool, &master, Uuid::new_v4(), cred.id, "x").await,
            Err(Error::NotFound)
        ));
        assert!(matches!(
            set_credential_label(&pool, &master, user.id, cred.id, &"x".repeat(65)).await,
            Err(Error::InvalidLabel)
        ));
        set_credential_label(&pool, &master, user.id, cred.id, "  ")
            .await
            .unwrap();
        assert!(
            fetch_credential_labels(&pool, &master, user.id)
                .await
                .unwrap()
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn wrong_master_key_fails_decryption() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        let id = user.id;
        store_user(&pool, &master, &user).await.unwrap();

        let wrong_master = MasterKey::from_hex(&"ff".repeat(32)).unwrap();
        let result = fetch_user(&pool, &wrong_master, id).await;
        assert!(result.is_err(), "decryption with wrong key should fail");
        Ok(())
    }

    /// Inject a malformed (too-short) blob directly into the DB and verify that
    /// `fetch_user` returns `Error::InvalidBlob`, exercising the
    /// `EncryptedBlob::from_bytes` error path inside `dec`.
    #[tokio::test]
    async fn fetch_user_with_malformed_blob_returns_error() -> sqlx::Result<()> {
        let pool = test_pool().await;
        use time::format_description::well_known::Rfc3339;

        let id = Uuid::new_v4();
        let created_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("format is valid");

        // 3 bytes is far too short for a valid AES-GCM blob (nonce alone is 12 bytes).
        let garbage: Vec<u8> = vec![0xde, 0xad, 0xbe];
        // A dummy index value (64 zeros) satisfies the NOT NULL constraint.
        let dummy_index = "0".repeat(64);
        sqlx::query(
            "INSERT INTO users (id, username, server, created_at, username_index) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id.to_string())
        .bind(&garbage)
        .bind(&garbage)
        .bind(created_at)
        .bind(dummy_index)
        .execute(&pool)
        .await?;

        let result = fetch_user(&pool, &master(), id).await;
        assert!(
            matches!(result, Err(Error::InvalidBlob)),
            "expected InvalidBlob, got {result:?}"
        );
        Ok(())
    }

    /// Exercise all `EncryptedStore` wrapper methods using an in-memory SQLite
    /// database so that every delegate method is covered.
    #[tokio::test]
    async fn encrypted_store_wrapper_methods() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();

        let user = sample_user();
        let user_id = user.id;
        store.store_user(&user).await.unwrap();

        let fetched = store.fetch_user(user_id).await.unwrap().unwrap();
        assert_eq!(fetched.username, "alice");

        let none = store.fetch_user(Uuid::new_v4()).await.unwrap();
        assert!(none.is_none());

        let cred = Credential {
            id: Uuid::new_v4(),
            user_id,
            data: b"passkey-data".to_vec(),
        };
        store.store_credential(&cred).await.unwrap();

        let creds = store.fetch_credentials(user_id).await.unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].data, b"passkey-data");

        // fetch_user_by_username via the wrapper
        let found = store
            .fetch_user_by_username("alice", "example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, user_id);
        assert_eq!(found.username, "alice");

        let missing = store
            .fetch_user_by_username("bob", "example.com")
            .await
            .unwrap();
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn delete_credential_removes_row() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        let user_id = user.id;
        store_user(&pool, &master, &user).await.unwrap();

        let cred = Credential {
            id: Uuid::new_v4(),
            user_id,
            data: b"webauthn-cred".to_vec(),
        };
        store_credential(&pool, &master, &cred).await.unwrap();

        delete_credential(&pool, user_id, cred.id).await.unwrap();

        let remaining = fetch_credentials(&pool, &master, user_id).await.unwrap();
        assert!(remaining.is_empty(), "credential should be deleted");
        Ok(())
    }

    #[tokio::test]
    async fn delete_credential_wrong_user_returns_not_found() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        let user_id = user.id;
        store_user(&pool, &master, &user).await.unwrap();

        let cred = Credential {
            id: Uuid::new_v4(),
            user_id,
            data: b"webauthn-cred".to_vec(),
        };
        store_credential(&pool, &master, &cred).await.unwrap();

        let other_user_id = Uuid::new_v4();
        let result = delete_credential(&pool, other_user_id, cred.id).await;
        assert!(
            matches!(result, Err(Error::NotFound)),
            "wrong user_id should return NotFound, got {result:?}"
        );

        // Credential must still be present
        let remaining = fetch_credentials(&pool, &master, user_id).await.unwrap();
        assert_eq!(
            remaining.len(),
            1,
            "credential must survive a failed delete"
        );
        Ok(())
    }

    /// `OffsetDateTime::format(&Rfc3339)` returns `Err` for years outside
    /// 0..=9999. Year -1 is valid for `time::Date` but RFC 3339 requires a
    /// 4-digit year, so the call fails with `Format::InvalidComponent("year")`.
    /// This exercises the `|e| Error::Time(e.to_string())` closure on the
    /// `format(&Rfc3339)?` line inside `store_user`.
    #[tokio::test]
    async fn store_user_with_bc_date_returns_time_error() -> sqlx::Result<()> {
        let pool = test_pool().await;
        use time::{Date, Month, Time};

        let date = Date::from_calendar_date(-1, Month::June, 15)
            .expect("year -1 is within time::Date range");
        let dt = OffsetDateTime::new_utc(date, Time::MIDNIGHT);
        let user = User {
            id: Uuid::new_v4(),
            username: "alice".to_string(),
            server: "example.com".to_string(),
            created_at: dt,
        };

        let result = store_user(&pool, &master(), &user).await;
        assert!(
            matches!(result, Err(Error::Time(_))),
            "expected Time error for year -1, got {result:?}"
        );
        Ok(())
    }

    /// Insert a row with a malformed `created_at` string to exercise the
    /// `OffsetDateTime::parse` error path in `fetch_user` (the
    /// `|e| Error::Time(e.to_string())` closure on the `parse(&Rfc3339)?` line).
    #[tokio::test]
    async fn fetch_user_with_malformed_date_returns_time_error() -> sqlx::Result<()> {
        let pool = test_pool().await;
        // Store a valid user so the encrypted fields are correct.
        let user = sample_user();
        let id = user.id;
        store_user(&pool, &master(), &user).await.unwrap();

        // Corrupt the created_at column so that parsing it as RFC 3339 fails.
        sqlx::query("UPDATE users SET created_at = 'not-a-valid-date' WHERE id = $1")
            .bind(id.to_string())
            .execute(&pool)
            .await?;

        let result = fetch_user(&pool, &master(), id).await;
        assert!(
            matches!(result, Err(Error::Time(_))),
            "expected Time error for malformed date, got {result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fetch_user_by_username_found() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user(); // username="alice", server="example.com"
        let id = user.id;
        store_user(&pool, &master, &user).await.unwrap();

        let found = fetch_user_by_username(&pool, &master, "alice", "example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, id);
        assert_eq!(found.username, "alice");
        assert_eq!(found.server, "example.com");
        Ok(())
    }

    #[tokio::test]
    async fn fetch_user_by_username_not_found() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let result = fetch_user_by_username(&pool, &master(), "nobody", "example.com")
            .await
            .unwrap();
        assert!(result.is_none());
        Ok(())
    }

    /// Verify that different master keys produce different username indexes,
    /// so a lookup with the wrong key returns None instead of the wrong user.
    #[tokio::test]
    async fn wrong_master_returns_none_for_username_lookup() -> sqlx::Result<()> {
        let pool = test_pool().await;
        let master = master();
        let user = sample_user();
        store_user(&pool, &master, &user).await.unwrap();

        let wrong_master = MasterKey::from_hex(&"ff".repeat(32)).unwrap();
        let result = fetch_user_by_username(&pool, &wrong_master, "alice", "example.com")
            .await
            .unwrap();
        assert!(
            result.is_none(),
            "wrong master key should not find the user"
        );
        Ok(())
    }

    fn new_master() -> MasterKey {
        MasterKey::from_hex(&"cd".repeat(32)).unwrap()
    }

    #[tokio::test]
    async fn oidc_keys_rotate_retire_prune_and_survive_master_rotation() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        assert!(store.oidc_signing_keys().await.unwrap().is_empty());

        store.add_oidc_signing_key("k1", &[1u8; 32]).await.unwrap();
        store.add_oidc_signing_key("k2", &[2u8; 32]).await.unwrap();
        let keys = store.oidc_signing_keys().await.unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].kid, "k2", "current key first");
        assert!(keys[0].retired_at.is_none());
        assert_eq!(*keys[1].seed, [1u8; 32]);
        assert!(keys[1].retired_at.is_some(), "the previous key is retired");

        // The seed is not stored in clear.
        let raw: Vec<Vec<u8>> = sqlx::query_scalar("SELECT seed FROM oidc_keys")
            .fetch_all(&store.pool)
            .await
            .unwrap();
        assert!(
            raw.iter()
                .all(|r| r.as_slice() != [1u8; 32] && r.as_slice() != [2u8; 32])
        );

        store.rotate_master_key(new_master()).await.unwrap();
        let keys = store.oidc_signing_keys().await.unwrap();
        assert_eq!(
            *keys[0].seed, [2u8; 32],
            "seeds re-encrypted under the new key"
        );

        // Pruning only drops retired keys older than the cut-off.
        let past = OffsetDateTime::now_utc() - time::Duration::hours(1);
        assert_eq!(store.prune_oidc_keys(past).await.unwrap(), 0);
        let future = OffsetDateTime::now_utc() + time::Duration::hours(1);
        assert_eq!(store.prune_oidc_keys(future).await.unwrap(), 1);
        let keys = store.oidc_signing_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, "k2");
    }

    #[tokio::test]
    async fn vsid_secret_is_random_and_stable() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();

        let first = store.vsid_secret().await.unwrap();
        assert_ne!(*first, [0u8; 32]);
        let again = store.vsid_secret().await.unwrap();
        assert_eq!(*first, *again, "stored once, then only read");

        let other = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        assert_ne!(
            *first,
            *other.vsid_secret().await.unwrap(),
            "two databases under one master key do not share it"
        );

        // Not stored in clear.
        let raw: Vec<u8> =
            sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'vsid'")
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert!(!raw.windows(32).any(|w| w == first.as_slice()));
    }

    #[tokio::test]
    async fn acme_secrets_are_encrypted_replaced_and_survive_a_rotation() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let vsid = store.vsid_secret().await.unwrap();
        assert!(
            store
                .acme_secret(AcmeSecret::Certificate)
                .await
                .unwrap()
                .is_none()
        );

        let pem = b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n";
        store
            .set_acme_secret(AcmeSecret::Certificate, pem)
            .await
            .unwrap();
        store
            .set_acme_secret(AcmeSecret::Account, b"{\"id\":\"a\"}")
            .await
            .unwrap();
        // Not stored in clear (core#75: keys encrypted at rest).
        let raw: Vec<u8> =
            sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'acme_certificate'")
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert!(
            !raw.windows(b"PRIVATE KEY".len())
                .any(|w| w == b"PRIVATE KEY")
        );

        // A renewal replaces it; the VSID secret is untouched.
        store
            .set_acme_secret(AcmeSecret::Certificate, b"renewed")
            .await
            .unwrap();
        assert_eq!(
            store
                .acme_secret(AcmeSecret::Certificate)
                .await
                .unwrap()
                .unwrap()
                .as_slice(),
            b"renewed"
        );
        assert_eq!(*store.vsid_secret().await.unwrap(), *vsid);

        store.rotate_master_key(new_master()).await.unwrap();
        assert_eq!(
            store
                .acme_secret(AcmeSecret::Account)
                .await
                .unwrap()
                .unwrap()
                .as_slice(),
            b"{\"id\":\"a\"}"
        );
    }

    #[tokio::test]
    async fn vsid_secret_survives_a_master_key_rotation() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let before = store.vsid_secret().await.unwrap();

        store.rotate_master_key(new_master()).await.unwrap();

        let after = store.vsid_secret().await.unwrap();
        assert_eq!(*before, *after);
    }

    #[tokio::test]
    async fn recovery_code_lifecycle_and_master_rotation() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let user = sample_user();
        store.store_user(&user).await.unwrap();
        assert_eq!(
            store.recovery_status(user.id).await.unwrap(),
            RecoveryStatus::default()
        );

        store
            .set_recovery_code(user.id, b"id-one!!", &[7u8; 32])
            .await
            .unwrap();
        // Replacing the code makes the previous one unknown.
        store
            .set_recovery_code(user.id, b"id-two!!", &[9u8; 32])
            .await
            .unwrap();
        assert!(store.find_recovery(b"id-one!!").await.unwrap().is_none());
        assert!(
            store
                .recovery_status(user.id)
                .await
                .unwrap()
                .code_created_at
                .is_some()
        );

        // Nothing readable in the table.
        let raw: Vec<Vec<u8>> = sqlx::query_scalar("SELECT verifier FROM account_recovery")
            .fetch_all(&store.pool)
            .await
            .unwrap();
        assert!(raw.iter().all(|v| v.as_slice() != [9u8; 32]));

        store.rotate_master_key(new_master()).await.unwrap();
        let (found_user, verifier) = store.find_recovery(b"id-two!!").await.unwrap().unwrap();
        assert_eq!(found_user, user.id);
        assert_eq!(
            verifier,
            vec![9u8; 32],
            "readable and findable after rotation"
        );

        let cred = Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            data: b"new passkey".to_vec(),
        };
        assert!(
            store
                .recover_with_credential(b"id-two!!", &cred)
                .await
                .unwrap()
        );
        assert_eq!(store.fetch_credentials(user.id).await.unwrap().len(), 1);
        // Consumed: a second use writes nothing.
        let again = Credential {
            id: Uuid::new_v4(),
            ..cred.clone()
        };
        assert!(
            !store
                .recover_with_credential(b"id-two!!", &again)
                .await
                .unwrap()
        );
        assert_eq!(store.fetch_credentials(user.id).await.unwrap().len(), 1);
        let status = store.recovery_status(user.id).await.unwrap();
        assert!(status.code_created_at.is_none());
        assert!(status.last_used_at.is_some());
    }

    #[tokio::test]
    async fn sessions_expire_idle_and_absolute_and_end_on_sign_out() {
        use std::time::Duration;
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let user = sample_user();
        store.store_user(&user).await.unwrap();

        let token = store
            .create_session(
                user.id,
                Duration::from_secs(3600),
                Duration::from_secs(43200),
            )
            .await
            .unwrap();
        assert_eq!(token.len(), 43, "base64url of 32 bytes");
        let info = store
            .use_session(&token, Duration::from_secs(3600))
            .await
            .unwrap()
            .expect("live session");
        assert_eq!(info.account_id, user.id);
        assert!(info.idle_expires_at <= info.expires_at);

        // Only the hash is stored.
        let stored: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM sessions")
            .fetch_all(&store.pool)
            .await
            .unwrap();
        assert!(stored.iter().all(|h| h.as_str() != token.as_str()));

        assert!(
            store
                .use_session("unknown", Duration::from_secs(3600))
                .await
                .unwrap()
                .is_none()
        );

        // Idle expiry: a session whose idle deadline passed is dead.
        sqlx::query("UPDATE sessions SET idle_expires_at = 1")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .use_session(&token, Duration::from_secs(3600))
                .await
                .unwrap()
                .is_none()
        );

        // Absolute expiry wins over use.
        let token = store
            .create_session(
                user.id,
                Duration::from_secs(3600),
                Duration::from_secs(43200),
            )
            .await
            .unwrap();
        sqlx::query("UPDATE sessions SET expires_at = 1 WHERE idle_expires_at > 1")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .use_session(&token, Duration::from_secs(3600))
                .await
                .unwrap()
                .is_none()
        );

        // Use never extends past the absolute end.
        let token = store
            .create_session(user.id, Duration::from_secs(3600), Duration::from_secs(60))
            .await
            .unwrap();
        let info = store
            .use_session(&token, Duration::from_secs(3600))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(info.idle_expires_at, info.expires_at);

        store.delete_session(&token).await.unwrap();
        assert!(
            store
                .use_session(&token, Duration::from_secs(3600))
                .await
                .unwrap()
                .is_none()
        );

        // Deleting the account ends its sessions.
        let token = store
            .create_session(
                user.id,
                Duration::from_secs(3600),
                Duration::from_secs(43200),
            )
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user.id.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .use_session(&token, Duration::from_secs(3600))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn rotate_master_key_round_trip() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();

        let user = sample_user();
        let user_id = user.id;
        store.store_user(&user).await.unwrap();
        let cred = Credential {
            id: Uuid::new_v4(),
            user_id,
            data: b"webauthn-credential-bytes".to_vec(),
        };
        store.store_credential(&cred).await.unwrap();
        store
            .set_credential_label(user_id, cred.id, "YubiKey")
            .await
            .unwrap();
        let ident = sample_identity(user_id);
        let ident_id = ident.id;
        store.store_identity(&ident).await.unwrap();
        let mut bare = sample_identity(user_id);
        bare.description = None;
        store.store_identity(&bare).await.unwrap();

        store.rotate_master_key(new_master()).await.unwrap();

        // Identities were re-encrypted too, with and without a description.
        let got = store
            .fetch_identity(user_id, ident_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.name, "Secret Persona");
        assert_eq!(got.description.as_deref(), Some("only my friends know"));
        assert_eq!(store.fetch_identities(user_id).await.unwrap().len(), 2);
        assert_eq!(
            store.fetch_credential_labels(user_id).await.unwrap()[&cred.id],
            "YubiKey"
        );

        // The store's own key was updated — every existing accessor keeps
        // working transparently against what rotation just wrote.
        let fetched = store.fetch_user(user_id).await.unwrap().unwrap();
        assert_eq!(fetched.username, "alice");
        assert_eq!(fetched.server, "example.com");

        let creds = store.fetch_credentials(user_id).await.unwrap();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].data, b"webauthn-credential-bytes");

        // The username_index was recomputed under the new key too — lookup
        // by username must still resolve, not just lookup by id.
        let found = store
            .fetch_user_by_username("alice", "example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, user_id);
    }

    #[tokio::test]
    async fn rotate_master_key_old_key_can_no_longer_decrypt() {
        let old_master = master();
        let mut store = EncryptedStore::new(&crate::testing::url().await, old_master)
            .await
            .unwrap();

        let user = sample_user();
        let user_id = user.id;
        store.store_user(&user).await.unwrap();

        store.rotate_master_key(new_master()).await.unwrap();

        // Read the now-rotated rows back out with the *old* key, standalone
        // (not through `store`, which already moved on to the new key).
        let result = fetch_user(&store.pool, &master(), user_id).await;
        assert!(
            result.is_err(),
            "the old master key should no longer decrypt rotated data"
        );
    }

    /// A failure partway through rotation (a malformed blob it can't decrypt)
    /// must roll back the *entire* transaction, not leave some rows rotated
    /// and others not.
    #[tokio::test]
    async fn rotate_master_key_rolls_back_entirely_on_partial_failure() {
        let old_master = master();
        let mut store = EncryptedStore::new(&crate::testing::url().await, old_master)
            .await
            .unwrap();

        // A normal, validly-encrypted user — processed successfully by the
        // `users` half of the rotation before the credential below is ever
        // reached.
        let user = sample_user();
        let user_id = user.id;
        store.store_user(&user).await.unwrap();

        // A credential with a deliberately malformed blob — too short to be
        // a valid AES-GCM blob (nonce alone is 12 bytes) — inserted directly
        // via raw SQL, bypassing `store_credential`'s normal encryption, so
        // rotation's `dec()` call on it fails.
        let cred_id = Uuid::new_v4();
        sqlx::query("INSERT INTO webauthn_credentials (id, user_id, data) VALUES ($1, $2, $3)")
            .bind(cred_id.to_string())
            .bind(user_id.to_string())
            .bind(vec![0xde, 0xad, 0xbe])
            .execute(&store.pool)
            .await
            .unwrap();

        let result = store.rotate_master_key(new_master()).await;
        assert!(
            result.is_err(),
            "rotation should fail on the malformed credential blob"
        );

        // The store itself only swaps to the new key on success — after a
        // failed rotation it must still be usable with the *old* key.
        let fetched = store.fetch_user(user_id).await.unwrap().unwrap();
        assert_eq!(fetched.username, "alice", "user row must not be rotated");

        // Prove it at the SQL level too: the username_index computed under
        // the old key must still be the one on disk — if the `users` UPDATE
        // had actually committed before the credential failure, it wouldn't.
        let old_idx = username_index(&master(), "alice", "example.com").unwrap();
        let row = sqlx::query("SELECT username_index FROM users WHERE id = $1")
            .bind(user_id.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap();
        let stored_idx: String = row.try_get("username_index").unwrap();
        assert_eq!(stored_idx, old_idx, "username_index must not be rotated");
    }

    #[tokio::test]
    async fn clients_are_registered_listed_authenticated_and_removed() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let uris = vec!["https://shop.example/callback".to_string()];

        let (site, secret) = store.create_client(" Shop ", &uris, true).await.unwrap();
        let secret = secret.expect("a confidential client gets a secret");
        assert_eq!(site.name, "Shop");
        assert!(site.confidential);
        assert_eq!(secret.len(), 43, "32 bytes in unpadded base64url");

        let (app, none) = store
            .create_client("App", &["http://localhost:3000/cb".to_string()], false)
            .await
            .unwrap();
        assert!(none.is_none() && !app.confidential);

        assert_eq!(
            store.fetch_client(&site.client_id).await.unwrap().as_ref(),
            Some(&site)
        );
        assert_eq!(store.list_clients().await.unwrap().len(), 2);
        assert!(store.fetch_client("unknown").await.unwrap().is_none());

        // The secret is checked against its hash; a public client has none.
        assert!(
            store
                .verify_client_secret(&site.client_id, &secret)
                .await
                .unwrap()
        );
        assert!(
            !store
                .verify_client_secret(&site.client_id, "wrong")
                .await
                .unwrap()
        );
        assert!(
            !store
                .verify_client_secret(&app.client_id, "")
                .await
                .unwrap()
        );
        assert!(
            !store
                .verify_client_secret("unknown", &secret)
                .await
                .unwrap()
        );

        // The secret itself is nowhere in the database.
        let stored: String =
            sqlx::query_scalar("SELECT secret_hash FROM clients WHERE client_id = $1")
                .bind(&site.client_id)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_ne!(stored, *secret);

        assert!(store.delete_client(&site.client_id).await.unwrap());
        assert!(!store.delete_client(&site.client_id).await.unwrap());
        assert!(store.fetch_client(&site.client_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn clients_need_a_name_and_safe_redirect_uris() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let ok = vec!["https://shop.example/cb".to_string()];
        for name in ["", "  ", "a\nb"] {
            assert!(matches!(
                store.create_client(name, &ok, false).await,
                Err(Error::InvalidClient(_))
            ));
        }
        for uri in [
            "",
            "/callback",
            "http://shop.example/cb",
            "https://shop.example/cb#fragment",
            "javascript:alert(1)",
        ] {
            assert!(
                matches!(
                    store.create_client("Shop", &[uri.to_string()], false).await,
                    Err(Error::InvalidClient(_))
                ),
                "{uri}"
            );
        }
        assert!(matches!(
            store.create_client("Shop", &[], false).await,
            Err(Error::InvalidClient(_))
        ));
    }

    #[tokio::test]
    async fn the_identity_chosen_for_a_client_is_remembered_per_account() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let user = sample_user();
        store.store_user(&user).await.unwrap();
        let mut other = sample_user();
        other.id = Uuid::new_v4();
        other.username = "other".into();
        store.store_user(&other).await.unwrap();
        let (site, _) = store
            .create_client("Shop", &["https://shop.example/cb".to_string()], false)
            .await
            .unwrap();
        let identity = |account_id: Uuid, name: &str| Identity {
            id: Uuid::new_v4(),
            account_id,
            name: name.into(),
            logo: "icon:ph:user".into(),
            color: "amber".into(),
            description: None,
            attributes: Attributes::new(),
            created_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
        };
        let (a, b, theirs) = (
            identity(user.id, "A"),
            identity(user.id, "B"),
            identity(other.id, "T"),
        );
        for i in [&a, &b, &theirs] {
            store.store_identity(i).await.unwrap();
        }

        assert_eq!(
            store
                .chosen_identity(user.id, &site.client_id)
                .await
                .unwrap(),
            None
        );
        store
            .set_chosen_identity(user.id, &site.client_id, a.id)
            .await
            .unwrap();
        store
            .set_chosen_identity(user.id, &site.client_id, b.id)
            .await
            .unwrap();
        assert_eq!(
            store
                .chosen_identity(user.id, &site.client_id)
                .await
                .unwrap(),
            Some(b.id)
        );
        assert_eq!(
            store
                .chosen_identity(other.id, &site.client_id)
                .await
                .unwrap(),
            None
        );

        // Another account's identity cannot be chosen.
        assert!(matches!(
            store
                .set_chosen_identity(user.id, &site.client_id, theirs.id)
                .await,
            Err(Error::NotFound)
        ));

        // Deleting the identity forgets the choice.
        store.delete_identity(user.id, b.id).await.unwrap();
        assert_eq!(
            store
                .chosen_identity(user.id, &site.client_id)
                .await
                .unwrap(),
            None
        );
    }

    /// Raw bytes of every column of `table`, to look for plaintext in.
    async fn dump(store: &EncryptedStore, table: &str, columns: &[&str]) -> Vec<u8> {
        let mut bytes = Vec::new();
        // The table and its columns are the test's own names, never input.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM {table}",
            columns.join(", ")
        )))
        .fetch_all(&store.pool)
        .await
        .unwrap();
        for row in rows {
            for column in columns {
                if let Ok(Some(blob)) = row.try_get::<Option<Vec<u8>>, _>(*column) {
                    bytes.extend(blob);
                }
            }
        }
        bytes
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    #[tokio::test]
    async fn attributes_are_stored_validated_and_unreadable_in_a_dump() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let user = sample_user();
        store.store_user(&user).await.unwrap();
        let mut identity = sample_identity(user.id);
        store.store_identity(&identity).await.unwrap();

        let stored = store
            .fetch_identity(user.id, identity.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.attributes, identity.attributes);
        let raw = dump(&store, "identities", &["attributes"]).await;
        assert!(!raw.is_empty());
        for readable in ["Hypatia", "private.example", "given_name", "email"] {
            assert!(!contains(&raw, readable), "{readable} readable in the dump");
        }

        // A value is trimmed; an invalid one changes nothing.
        identity
            .attributes
            .insert(Attribute::FamilyName, "  of Alexandria ".into());
        store.update_identity(&identity).await.unwrap();
        identity
            .attributes
            .insert(Attribute::Email, "not an address".into());
        assert!(matches!(
            store.update_identity(&identity).await,
            Err(Error::InvalidIdentity(_))
        ));
        let stored = store
            .fetch_identity(user.id, identity.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.attributes[&Attribute::FamilyName], "of Alexandria");
        assert_eq!(
            stored.attributes[&Attribute::Email],
            "hypatia@private.example"
        );

        // No attribute at all is stored as nothing.
        identity.attributes.clear();
        store.update_identity(&identity).await.unwrap();
        assert!(dump(&store, "identities", &["attributes"]).await.is_empty());
        let stored = store
            .fetch_identity(user.id, identity.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.attributes.is_empty());
    }

    #[tokio::test]
    async fn a_client_may_ask_for_what_its_registration_lists() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let (site, _) = store
            .create_client("Shop", &["https://shop.example/cb".to_string()], false)
            .await
            .unwrap();
        assert!(site.attributes.is_empty(), "nothing until it is said");

        let asked = BTreeMap::from([
            (Attribute::Email, Need::Required),
            (Attribute::GivenName, Need::Optional),
        ]);
        assert!(
            store
                .set_client_attributes(&site.client_id, &asked)
                .await
                .unwrap()
        );
        let stored = store.fetch_client(&site.client_id).await.unwrap().unwrap();
        assert_eq!(stored.attributes, asked);
        assert_eq!(store.list_clients().await.unwrap()[0].attributes, asked);

        assert!(
            !store
                .set_client_attributes("no-such-client", &asked)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn grants_record_what_was_decided_and_are_withdrawn() {
        let mut store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let user = sample_user();
        store.store_user(&user).await.unwrap();
        let mut other = sample_user();
        other.id = Uuid::new_v4();
        other.username = "other".into();
        store.store_user(&other).await.unwrap();
        let identity = sample_identity(user.id);
        store.store_identity(&identity).await.unwrap();
        let (shop, _) = store
            .create_client("Shop", &["https://shop.example/cb".to_string()], false)
            .await
            .unwrap();
        let (forum, _) = store
            .create_client("Forum", &["https://forum.example/cb".to_string()], false)
            .await
            .unwrap();

        // A sign-in where nothing was asked is recorded all the same.
        let grant = store
            .record_grant(user.id, identity.id, &forum.client_id, &BTreeMap::new())
            .await
            .unwrap();
        assert!(grant.decisions.is_empty());

        // One attribute accepted, one refused.
        let decided = BTreeMap::from([
            (
                Attribute::Email,
                Some("hypatia@private.example".to_string()),
            ),
            (Attribute::GivenName, None),
        ]);
        let grant = store
            .record_grant(user.id, identity.id, &shop.client_id, &decided)
            .await
            .unwrap();
        assert_eq!(
            grant.shared(Attribute::Email),
            Some("hypatia@private.example")
        );
        assert!(grant.refused(Attribute::GivenName));
        assert!(!grant.refused(Attribute::Email));
        assert_eq!(grant.shared(Attribute::FamilyName), None);
        assert!(!grant.refused(Attribute::FamilyName), "never asked");

        // Nothing of it can be read in a dump.
        let raw = dump(&store, "grants", &["decisions"]).await;
        for readable in ["hypatia", "private.example", "email", "given_name"] {
            assert!(!contains(&raw, readable), "{readable} readable in the dump");
        }

        // Another sign-in that decides nothing keeps the decisions; a value
        // accepted again keeps its date, a new value replaces the old one.
        sqlx::query("UPDATE grants SET created_at = 1000, last_used_at = 1000")
            .execute(&store.pool)
            .await
            .unwrap();
        let grant = store
            .record_grant(user.id, identity.id, &shop.client_id, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(grant.created_at, 1000);
        assert!(grant.last_used_at > 1000);
        assert_eq!(grant.decisions.len(), 2);
        let first_accepted_at = grant.decisions[&Attribute::Email].at;
        let again = BTreeMap::from([(
            Attribute::Email,
            Some("hypatia@private.example".to_string()),
        )]);
        let grant = store
            .record_grant(user.id, identity.id, &shop.client_id, &again)
            .await
            .unwrap();
        assert_eq!(grant.decisions[&Attribute::Email].at, first_accepted_at);
        let changed = BTreeMap::from([(Attribute::Email, Some("h@new.example".to_string()))]);
        let grant = store
            .record_grant(user.id, identity.id, &shop.client_id, &changed)
            .await
            .unwrap();
        assert_eq!(grant.shared(Attribute::Email), Some("h@new.example"));

        // Read back per client and per identity, for the right account only.
        let for_shop = store
            .grants_for_client(user.id, &shop.client_id)
            .await
            .unwrap();
        assert_eq!(for_shop, vec![grant.clone()]);
        assert!(
            store
                .grants_for_client(other.id, &shop.client_id)
                .await
                .unwrap()
                .is_empty()
        );
        let of_identity = store
            .grants_of_identity(user.id, identity.id)
            .await
            .unwrap();
        let names: Vec<&str> = of_identity.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names, ["Shop", "Forum"], "the latest sign-in first");
        assert!(
            store
                .grants_of_identity(other.id, identity.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            store
                .record_grant(other.id, identity.id, &shop.client_id, &BTreeMap::new())
                .await,
            Err(Error::NotFound)
        ));

        // A rotation of the master key keeps attributes and grants readable.
        store
            .rotate_master_key(MasterKey::from_hex(&"cd".repeat(32)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            store
                .grants_for_client(user.id, &shop.client_id)
                .await
                .unwrap(),
            vec![grant]
        );
        assert_eq!(
            store
                .fetch_identity(user.id, identity.id)
                .await
                .unwrap()
                .unwrap()
                .attributes,
            identity.attributes
        );

        // Withdrawing one attribute forgets that decision only.
        assert!(matches!(
            store
                .withdraw_grant(other.id, identity.id, &shop.client_id, None)
                .await,
            Err(Error::NotFound)
        ));
        store
            .withdraw_grant(
                user.id,
                identity.id,
                &shop.client_id,
                Some(Attribute::Email),
            )
            .await
            .unwrap();
        let grant = &store
            .grants_for_client(user.id, &shop.client_id)
            .await
            .unwrap()[0];
        assert_eq!(grant.shared(Attribute::Email), None);
        assert!(grant.refused(Attribute::GivenName));
        assert!(matches!(
            store
                .withdraw_grant(
                    user.id,
                    identity.id,
                    &shop.client_id,
                    Some(Attribute::Email)
                )
                .await,
            Err(Error::NotFound)
        ));

        // Withdrawing everything removes the record and the remembered choice.
        store
            .set_chosen_identity(user.id, &shop.client_id, identity.id)
            .await
            .unwrap();
        store
            .withdraw_grant(user.id, identity.id, &shop.client_id, None)
            .await
            .unwrap();
        assert!(
            store
                .grants_for_client(user.id, &shop.client_id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .chosen_identity(user.id, &shop.client_id)
                .await
                .unwrap(),
            None
        );

        // What is left goes with its application, or with its identity.
        assert_eq!(
            store
                .grants_of_identity(user.id, identity.id)
                .await
                .unwrap()
                .len(),
            1
        );
        store.delete_client(&forum.client_id).await.unwrap();
        assert!(
            store
                .grants_of_identity(user.id, identity.id)
                .await
                .unwrap()
                .is_empty()
        );
        store
            .record_grant(user.id, identity.id, &shop.client_id, &BTreeMap::new())
            .await
            .unwrap();
        store.delete_identity(user.id, identity.id).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM grants")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    /// Every table that holds something about an account is emptied of it,
    /// and of it only.
    #[tokio::test]
    async fn deleting_an_account_leaves_no_row_about_it() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let (site, _) = store
            .create_client("Shop", &["https://shop.example/cb".to_string()], false)
            .await
            .unwrap();
        let mut accounts = Vec::new();
        for name in ["leaving", "staying"] {
            let mut user = sample_user();
            user.id = Uuid::new_v4();
            user.username = name.into();
            store.store_user(&user).await.unwrap();
            store
                .store_credential(&Credential {
                    id: Uuid::new_v4(),
                    user_id: user.id,
                    data: b"passkey".to_vec(),
                })
                .await
                .unwrap();
            store
                .set_recovery_code(user.id, &[7u8; 8], &[9u8; 32])
                .await
                .ok();
            store
                .create_session(
                    user.id,
                    std::time::Duration::from_secs(60),
                    std::time::Duration::from_secs(600),
                )
                .await
                .unwrap();
            let identity = sample_identity(user.id);
            store.store_identity(&identity).await.unwrap();
            store
                .set_chosen_identity(user.id, &site.client_id, identity.id)
                .await
                .unwrap();
            store
                .record_grant(user.id, identity.id, &site.client_id, &BTreeMap::new())
                .await
                .unwrap();
            accounts.push((user.id, identity.id));
        }
        let (leaving, leaving_identity) = accounts[0];

        // Rows per table that name an account or one of its identities.
        let rows = async |account: Uuid, identity: Uuid| -> Vec<i64> {
            let mut counts = Vec::new();
            for (table, column, id) in [
                ("users", "id", account),
                ("webauthn_credentials", "user_id", account),
                ("account_recovery", "user_id", account),
                ("sessions", "account_id", account),
                ("identities", "account_id", account),
                ("client_identities", "account_id", account),
                ("grants", "identity_id", identity),
            ] {
                let count: i64 =
                    // The test's own table and column names, never input.
                    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                        "SELECT COUNT(*) FROM {table} WHERE {column} = $1"
                    )))
                        .bind(id.to_string())
                        .fetch_one(&store.pool)
                        .await
                        .unwrap();
                counts.push(count);
            }
            counts
        };
        // The second recovery code has the same public part as the first and
        // is refused: one account has a code, which is enough here.
        let before = rows(leaving, leaving_identity).await;
        assert!(before.iter().all(|n| *n == 1), "{before:?}");
        let other_before = rows(accounts[1].0, accounts[1].1).await;

        assert!(store.delete_account(leaving).await.unwrap());
        assert_eq!(rows(leaving, leaving_identity).await, vec![0; 7]);
        assert_eq!(rows(accounts[1].0, accounts[1].1).await, other_before);
        assert!(
            !store.delete_account(leaving).await.unwrap(),
            "gone is gone"
        );
        // The application itself is not the account's: it stays.
        assert!(store.fetch_client(&site.client_id).await.unwrap().is_some());
    }

    fn described(name: &str, fetched_at: i64) -> Client {
        Client {
            client_id: "https://shop.example/oauth-client-metadata.json".into(),
            name: name.into(),
            redirect_uris: vec!["https://shop.example/cb".into()],
            confidential: false,
            attributes: BTreeMap::from([(Attribute::Email, Need::Optional)]),
            created_at: 100,
            multi_identity: false,
            manage_uri: None,
            document: Some(crate::model::ClientDocument {
                application_type: crate::model::ApplicationType::Web,
                auth: crate::model::ClientAuth::None,
                jwks: None,
                jwks_uri: None,
                client_uri: None,
                logo_uri: Some("https://shop.example/logo.png".into()),
                fetched_at,
            }),
        }
    }

    #[tokio::test]
    async fn a_described_client_is_kept_and_replaced_by_its_latest_document() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        store
            .save_described_client(&described("Shop", 1))
            .await
            .unwrap();
        let kept = store
            .fetch_client("https://shop.example/oauth-client-metadata.json")
            .await
            .unwrap()
            .unwrap();
        assert!(kept.described());
        assert_eq!(kept, described("Shop", 1));

        store
            .save_described_client(&described("Shop 2", 2))
            .await
            .unwrap();
        let kept = store
            .fetch_client("https://shop.example/oauth-client-metadata.json")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.name, "Shop 2");
        assert_eq!(kept.document.unwrap().fetched_at, 2);
        assert_eq!(store.list_clients().await.unwrap().len(), 1);

        // A registered client is never overwritten by a document.
        let (site, _) = store
            .create_client("Registered", &["https://a.example/cb".into()], false)
            .await
            .unwrap();
        let mut fake = described("Fake", 3);
        fake.client_id = site.client_id.clone();
        store.save_described_client(&fake).await.unwrap();
        let site = store.fetch_client(&site.client_id).await.unwrap().unwrap();
        assert_eq!(site.name, "Registered");
        assert!(!site.described());
    }

    #[tokio::test]
    async fn the_client_policy_is_open_until_set_and_lists_are_exclusive() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        let url = "https://shop.example/oauth-client-metadata.json";
        assert_eq!(store.client_policy().await.unwrap(), ClientPolicy::Open);
        for policy in [
            ClientPolicy::Listed,
            ClientPolicy::Registered,
            ClientPolicy::Open,
        ] {
            store.set_client_policy(policy).await.unwrap();
            assert_eq!(store.client_policy().await.unwrap(), policy);
        }
        assert_eq!(store.client_list(url).await.unwrap(), None);
        assert!(
            store
                .set_client_list(url, Some(ClientList::Accepted))
                .await
                .unwrap()
        );
        assert!(
            !store
                .set_client_list(url, Some(ClientList::Accepted))
                .await
                .unwrap()
        );
        assert!(
            store
                .set_client_list(url, Some(ClientList::Refused))
                .await
                .unwrap()
        );
        assert_eq!(
            store.client_list(url).await.unwrap(),
            Some(ClientList::Refused)
        );
        assert_eq!(
            store.client_lists().await.unwrap(),
            vec![(url.to_owned(), ClientList::Refused)]
        );
        assert!(store.set_client_list(url, None).await.unwrap());
        assert!(!store.set_client_list(url, None).await.unwrap());
        assert!(store.client_lists().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_cap_on_described_clients_is_every_attribute_until_set() {
        let store = EncryptedStore::new(&crate::testing::url().await, master())
            .await
            .unwrap();
        assert_eq!(
            store.described_attributes().await.unwrap().len(),
            Attribute::ALL.len()
        );
        let cap = BTreeSet::from([Attribute::GivenName]);
        store.set_described_attributes(&cap).await.unwrap();
        assert_eq!(store.described_attributes().await.unwrap(), cap);
        store
            .set_described_attributes(&BTreeSet::new())
            .await
            .unwrap();
        assert!(store.described_attributes().await.unwrap().is_empty());
    }
}
