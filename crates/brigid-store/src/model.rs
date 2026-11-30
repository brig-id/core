//! Data models for brigid-store.

use std::collections::BTreeMap;

use brigid_identity::{Attribute, Attributes, Need};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// A brig·id user record.
#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub server: String,
    pub created_at: OffsetDateTime,
}

/// A WebAuthn credential bound to a user.
///
/// The `data` field holds arbitrary serialised credential bytes that are
/// encrypted end-to-end before storage.
#[derive(Debug, Clone)]
pub struct Credential {
    pub id: Uuid,
    pub user_id: Uuid,
    pub data: Vec<u8>,
}

/// An identity of an account (`users`). Its `name`, `logo` and `description`
/// are labels for the person, inside brig·id: no relying party receives
/// them. `logo` is an `icon:<style>:<name>` reference. A relying party
/// receives the VSID derived from `id`, and the `attributes` the person
/// accepted to share with it ([`Grant`]).
#[derive(Debug, Clone)]
pub struct Identity {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub logo: String,
    /// One of `brigid_identity::COLORS`.
    pub color: String,
    pub description: Option<String>,
    /// What the identity can share. An absent attribute has no value.
    pub attributes: Attributes,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// What the server keeps to hold its own certificate (ACME).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeSecret {
    /// The account at the certificate authority: its key and URL.
    Account,
    /// The current certificate chain and its private key.
    Certificate,
}

impl AcmeSecret {
    /// Its row in `server_secrets`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Account => "acme_account",
            Self::Certificate => "acme_certificate",
        }
    }
}

/// A stored OIDC signing key: its `kid` and decrypted 32-byte seed.
/// `retired_at` is `None` for the current key.
pub struct StoredOidcKey {
    pub kid: String,
    pub seed: zeroize::Zeroizing<[u8; 32]>,
    pub created_at: OffsetDateTime,
    pub retired_at: Option<OffsetDateTime>,
}

/// Where an account stands with its recovery code (spec `protocol.md` §7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryStatus {
    /// When the current code was generated; `None` when there is no usable code.
    pub code_created_at: Option<OffsetDateTime>,
    /// When a code was last used to recover the account.
    pub last_used_at: Option<OffsetDateTime>,
}

/// A registered relying party (spec `protocol.md` §6): a site that may ask this server to
/// sign people in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub client_id: String,
    /// Shown to the person on the page that links an identity to the site.
    pub name: String,
    /// Where the person may be sent back, compared exactly.
    pub redirect_uris: Vec<String>,
    /// Whether the client authenticates with a secret at the token endpoint.
    /// A public client has none.
    pub confidential: bool,
    /// The attributes it may ask for, and whether it needs each one. A
    /// request for anything else is refused.
    pub attributes: BTreeMap<Attribute, Need>,
    /// Unix seconds.
    pub created_at: i64,
    /// For a client that describes itself (its `client_id` is the URL of a
    /// document it publishes, protocol.md §6): what the document says besides
    /// the fields above. `None` for a client registered on the machine.
    pub document: Option<ClientDocument>,
    /// Whether it is a multi-identity service (model.md §4): it asks to see
    /// several identities of a person together. Whether it does is the
    /// operator's decision ([`MultiIdentityPolicy`]).
    pub multi_identity: bool,
    /// The address of its own settings, shown next to it in the account.
    pub manage_uri: Option<String>,
}

impl Client {
    /// Whether the client describes itself in a document it publishes,
    /// instead of being registered on the machine.
    pub fn described(&self) -> bool {
        self.document.is_some()
    }
}

/// What the server keeps of a client's own document (protocol.md §6),
/// besides its name, redirect URIs and attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientDocument {
    /// `web` (runs on a server or in a browser page) or `native` (a desktop
    /// or mobile application, RFC 8252).
    pub application_type: ApplicationType,
    /// How it authenticates at the token endpoint.
    pub auth: ClientAuth,
    /// Its public keys, given in the document (`jwks`), for `private_key_jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    /// Where its public keys are published (`jwks_uri`), for `private_key_jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Its home page, as it declares it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    /// Its logo, as it declares it: shown only for a client the operator
    /// accepted, since anyone can declare anyone's logo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    /// When the server last read a valid document (Unix seconds).
    pub fetched_at: i64,
}

/// The kind of a client that describes itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationType {
    Web,
    Native,
}

/// How a client that describes itself authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// It does not: PKCE alone ties it to the code (a page in a browser, a
    /// native application).
    None,
    /// A JWT signed by one of its keys (RFC 7523).
    PrivateKeyJwt,
}

/// Which clients that describe themselves this server accepts
/// (protocol.md §6, the operator's policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientPolicy {
    /// None: only the clients registered on the machine.
    Registered,
    /// Any, except those on the list of refused clients. The default.
    Open,
    /// Only those on the list of accepted clients.
    Listed,
}

impl ClientPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Open => "open",
            Self::Listed => "listed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "registered" => Some(Self::Registered),
            "open" => Some(Self::Open),
            "listed" => Some(Self::Listed),
            _ => None,
        }
    }
}

/// Which multi-identity services may receive a projection (model.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiIdentityPolicy {
    /// None: every client is a normal one. The default, until the operator
    /// chooses.
    Off,
    /// Only the services the operator approved.
    Approved,
    /// Any service, except those the operator refused.
    All,
}

impl MultiIdentityPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Approved => "approved",
            Self::All => "all",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "approved" => Some(Self::Approved),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// Whether a service with the operator's `decision` about it receives a
    /// projection under this policy.
    pub fn allows(self, decision: Option<MultiIdentityDecision>) -> bool {
        match (self, decision) {
            (Self::Off, _) | (_, Some(MultiIdentityDecision::Refused)) => false,
            (Self::Approved, decision) => decision == Some(MultiIdentityDecision::Approved),
            (Self::All, _) => true,
        }
    }
}

/// How a server follows the project's lists of multi-identity services
/// (security-model.md §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiIdentityLists {
    /// Reads nothing. The default, until the operator chooses.
    Ignored,
    /// Shows the lists to the administrator, who decides service by service.
    Suggestions,
    /// Follows them wherever the operator decided nothing.
    Automatic,
}

impl MultiIdentityLists {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignored => "ignored",
            Self::Suggestions => "suggestions",
            Self::Automatic => "automatic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ignored" => Some(Self::Ignored),
            "suggestions" => Some(Self::Suggestions),
            "automatic" => Some(Self::Automatic),
            _ => None,
        }
    }
}

/// One service on a list of the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    pub client_id: String,
    pub name: String,
    /// The criterion it meets, or why it is blocked, with its evidence.
    pub reason: String,
    pub contact: String,
    /// `YYYY-MM-DD`.
    pub since: String,
}

/// The last valid copy of the project's lists this server holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldList {
    /// Only grows: an older file is refused.
    pub version: u64,
    /// When the project signed it (Unix seconds).
    pub issued_at: i64,
    pub allow: Vec<ListEntry>,
    pub block: Vec<ListEntry>,
}

impl HeldList {
    /// What the lists say about `client_id`, if anything.
    pub fn decision(&self, client_id: &str) -> Option<MultiIdentityDecision> {
        if self.block.iter().any(|e| e.client_id == client_id) {
            Some(MultiIdentityDecision::Refused)
        } else if self.allow.iter().any(|e| e.client_id == client_id) {
            Some(MultiIdentityDecision::Approved)
        } else {
            None
        }
    }
}

/// The operator's decision about one multi-identity service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiIdentityDecision {
    Approved,
    Refused,
}

impl MultiIdentityDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Refused => "refused",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "approved" => Some(Self::Approved),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

/// What one multi-identity service sees of an account (model.md §4): its
/// identities there, each with the appearance it has for that service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projection {
    /// What its PSID is derived from (protocol.md §2). Never sent.
    pub id: Uuid,
    pub account_id: Uuid,
    pub client_id: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// In the order of the account's identities.
    pub identities: Vec<ProjectedIdentity>,
}

/// One identity of a projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedIdentity {
    pub identity_id: Uuid,
    /// What the person changed for that service; empty when it looks as it
    /// does in brig·id.
    pub appearance: Appearance,
    /// Unix seconds.
    pub added_at: i64,
}

/// How an identity looks for one service, where it differs from the
/// identity's own label. A field left out is the identity's own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Appearance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

impl Appearance {
    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.logo.is_none() && self.color.is_none()
    }

    /// The name, logo and colour the service sees of `identity`.
    pub fn of<'a>(&'a self, identity: &'a Identity) -> (&'a str, &'a str, &'a str) {
        (
            self.name.as_deref().unwrap_or(&identity.name),
            self.logo.as_deref().unwrap_or(&identity.logo),
            self.color.as_deref().unwrap_or(&identity.color),
        )
    }
}

/// A list of the operator's, for clients that describe themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientList {
    Accepted,
    Refused,
}

impl ClientList {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

/// What a person decided about one attribute for one relying party.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// The value they accepted to share; `None` when they refused. A person
    /// accepts a value, not a field name: once the identity's value differs
    /// from this one, nothing is accepted any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// When they decided (Unix seconds).
    pub at: i64,
}

/// What an identity gave a relying party: it exists from the first sign-in
/// there, with no decision when nothing was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub identity_id: Uuid,
    pub client_id: String,
    pub decisions: BTreeMap<Attribute, Decision>,
    /// The first sign-in (Unix seconds).
    pub created_at: i64,
    /// The latest sign-in (Unix seconds).
    pub last_used_at: i64,
}

impl Grant {
    /// The value of `attribute` the person accepted to share, if they did.
    pub fn shared(&self, attribute: Attribute) -> Option<&str> {
        self.decisions.get(&attribute)?.value.as_deref()
    }

    /// Whether the person refused to share `attribute`.
    pub fn refused(&self, attribute: Attribute) -> bool {
        self.decisions
            .get(&attribute)
            .is_some_and(|decision| decision.value.is_none())
    }
}

/// What a link handed out by the server is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Creates the first account, as administrator.
    Setup,
    /// Grants the role to the signed-in account that opens it.
    Admin,
    /// Creates an ordinary account.
    Invitation,
}

impl LinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Admin => "admin",
            Self::Invitation => "invitation",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "setup" => Some(Self::Setup),
            "admin" => Some(Self::Admin),
            "invitation" => Some(Self::Invitation),
            _ => None,
        }
    }
}

/// A link as its maker sees it afterwards: never the link itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub id: Uuid,
    pub kind: LinkKind,
    /// How many more times it can be used.
    pub uses_left: i64,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Who may create an account on this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignupPolicy {
    /// Anyone.
    Open,
    /// Whoever holds an invitation. The default: a server is not open to
    /// strangers until its administrator says so.
    Invitation,
    /// Nobody.
    Closed,
}

impl SignupPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Invitation => "invitation",
            Self::Closed => "closed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "invitation" => Some(Self::Invitation),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// A limit an administrator sets for this server, open to others: what one
/// account, or one address, can create. Each has a default and a maximum
/// fixed here; the value set is stored like the sign-up policy.
///
/// An account above a lowered limit keeps what it has, and adds nothing
/// until it is below it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    /// How many identities one account can have.
    IdentitiesPerAccount,
    /// How many passkeys one account can have. A passkey enrolled with the
    /// recovery code is always accepted: it is how a person gets back in.
    PasskeysPerAccount,
    /// How many accounts can be created from one client address in a day
    /// (UTC), whatever the sign-up policy.
    SignUpsPerIpPerDay,
}

impl Limit {
    /// Every limit, in the order the administration lists them.
    pub const ALL: [Limit; 3] = [
        Limit::IdentitiesPerAccount,
        Limit::PasskeysPerAccount,
        Limit::SignUpsPerIpPerDay,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::IdentitiesPerAccount => "identities_per_account",
            Self::PasskeysPerAccount => "passkeys_per_account",
            Self::SignUpsPerIpPerDay => "sign_ups_per_ip_per_day",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|limit| limit.name() == name)
    }

    /// The value until an administrator sets another.
    pub fn default_value(self) -> u32 {
        match self {
            Self::IdentitiesPerAccount => 20,
            Self::PasskeysPerAccount => 10,
            Self::SignUpsPerIpPerDay => 5,
        }
    }

    /// The highest value an administrator can set.
    pub fn max(self) -> u32 {
        match self {
            Self::IdentitiesPerAccount => 200,
            Self::PasskeysPerAccount => 50,
            Self::SignUpsPerIpPerDay => 1000,
        }
    }

    /// The setting the value is stored under.
    pub(crate) fn setting(self) -> String {
        format!("limit.{}", self.name())
    }
}

impl std::fmt::Display for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What an administrator sees of an account: enough to run the server,
/// nothing of what the person does with it. No identity, no label, no
/// attribute, no application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: Uuid,
    /// The generated username: what the person's passkey manager shows.
    pub username: String,
    pub created_at: OffsetDateTime,
    pub admin: bool,
    /// Unix seconds since when it is suspended.
    pub suspended_at: Option<i64>,
    /// Unix seconds of the last passkey ceremony that opened a session.
    pub last_sign_in_at: Option<i64>,
    pub passkeys: i64,
    /// Whether it has a usable recovery code.
    pub recovery_code: bool,
}

/// Where an account stands for the server: its role, and whether it may
/// sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountStanding {
    pub admin: bool,
    pub suspended: bool,
}

/// One administrative action, as it is logged.
///
/// Accounts are named by their identifier, never by a name: the name is
/// looked up when the log is read, and an entry about an account that was
/// deleted since names nobody. Nothing an account's identities are or do is
/// ever written here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAction {
    /// What was done, e.g. `account.suspend`.
    pub action: String,
    /// The account that did it; `None` for the machine's command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Uuid>,
    /// The account it was done to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<Uuid>,
    /// The application it was done to, by its registered name, or a value
    /// that was set (a sign-up policy). Never personal data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// An entry of the log of administrative actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminLogEntry {
    /// Unix seconds.
    pub at: i64,
    pub action: AdminAction,
}
