//! Multi-identity services and their projections (spec `model.md` §4).
//!
//! A projection is what one multi-identity service sees of an account: the
//! identities the person showed it together, each with the appearance it has
//! there. It belongs to one account and one client. Which services may
//! receive one is the operator's decision: a setting (`multi_identity`) and a
//! decision per service.

use sqlx::Row as _;
use uuid::Uuid;

use crate::{
    error::{Error, Result},
    model::{
        Appearance, HeldList, MultiIdentityDecision, MultiIdentityLists, MultiIdentityPolicy,
        ProjectedIdentity, Projection,
    },
    store::{EncryptedStore, dec_json, enc_json, now_unix, user_key},
};

/// A changed appearance, checked like the label it stands for: a name as an
/// identity's name, a logo and a colour from their sets. Fields left empty
/// mean "as in brig·id".
fn validated(appearance: &Appearance) -> Result<Appearance> {
    let name = match appearance.name.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(name) => Some(brigid_identity::validate_name(name)?),
    };
    let logo = match appearance.logo.as_deref() {
        None | Some("") => None,
        Some(logo) => {
            brigid_identity::validate_logo(logo)?;
            Some(logo.to_owned())
        }
    };
    let color = match appearance.color.as_deref() {
        None | Some("") => None,
        Some(color) => {
            brigid_identity::validate_color(color)?;
            Some(color.to_owned())
        }
    };
    Ok(Appearance { name, logo, color })
}

impl EncryptedStore {
    /// Which multi-identity services may receive a projection: `off` until
    /// the operator chooses.
    pub async fn multi_identity_policy(&self) -> Result<MultiIdentityPolicy> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE name = 'multi_identity'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(value
            .as_deref()
            .and_then(MultiIdentityPolicy::parse)
            .unwrap_or(MultiIdentityPolicy::Off))
    }

    /// Whether the operator chose a policy at all: a server where nobody
    /// answered treats it as `off`, and says how to choose.
    pub async fn multi_identity_policy_chosen(&self) -> Result<bool> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE name = 'multi_identity'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(value.is_some())
    }

    pub async fn set_multi_identity_policy(&self, policy: MultiIdentityPolicy) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (name, value) VALUES ('multi_identity', $1) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        )
        .bind(policy.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The operator's decision about the service `client_id`, if any.
    pub async fn multi_identity_decision(
        &self,
        client_id: &str,
    ) -> Result<Option<MultiIdentityDecision>> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT decision FROM multi_identity_clients WHERE client_id = $1")
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(value.as_deref().and_then(MultiIdentityDecision::parse))
    }

    /// Every decision the operator made, by `client_id`.
    pub async fn multi_identity_decisions(&self) -> Result<Vec<(String, MultiIdentityDecision)>> {
        let rows = sqlx::query(
            "SELECT client_id, decision FROM multi_identity_clients ORDER BY created_at, client_id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let decision: String = row.try_get("decision")?;
                Ok((
                    row.try_get("client_id")?,
                    MultiIdentityDecision::parse(&decision).ok_or(Error::InvalidBlob)?,
                ))
            })
            .collect()
    }

    /// Approve or refuse a service, or forget the decision. Returns whether
    /// something changed.
    pub async fn set_multi_identity_decision(
        &self,
        client_id: &str,
        decision: Option<MultiIdentityDecision>,
    ) -> Result<bool> {
        let done = match decision {
            Some(decision) => {
                sqlx::query(
                    "INSERT INTO multi_identity_clients (client_id, decision, created_at) \
                     VALUES ($1, $2, $3) ON CONFLICT (client_id) DO UPDATE \
                     SET decision = excluded.decision, created_at = excluded.created_at \
                     WHERE multi_identity_clients.decision != excluded.decision",
                )
                .bind(client_id)
                .bind(decision.as_str())
                .bind(now_unix())
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query("DELETE FROM multi_identity_clients WHERE client_id = $1")
                    .bind(client_id)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(done.rows_affected() > 0)
    }

    /// Whether the service `client_id`, which says it is a multi-identity
    /// one, receives a projection on this server: the operator's decision
    /// about it, or else, when the server follows the project's lists
    /// automatically, what they say.
    pub async fn allows_projection(&self, client_id: &str) -> Result<bool> {
        let policy = self.multi_identity_policy().await?;
        if policy == MultiIdentityPolicy::Off {
            return Ok(false);
        }
        let mut decision = self.multi_identity_decision(client_id).await?;
        if decision.is_none() && self.multi_identity_lists().await? == MultiIdentityLists::Automatic
        {
            decision = self
                .held_multi_identity_list()
                .await?
                .and_then(|list| list.decision(client_id));
        }
        Ok(policy.allows(decision))
    }

    async fn setting(&self, name: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn set_setting(&self, name: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(value) => {
                sqlx::query(
                    "INSERT INTO settings (name, value) VALUES ($1, $2) \
                     ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                )
                .bind(name)
                .bind(value)
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query("DELETE FROM settings WHERE name = $1")
                    .bind(name)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(())
    }

    /// How the server follows the project's lists: `ignored` until the
    /// operator chooses.
    pub async fn multi_identity_lists(&self) -> Result<MultiIdentityLists> {
        Ok(self
            .setting("multi_identity_lists")
            .await?
            .as_deref()
            .and_then(MultiIdentityLists::parse)
            .unwrap_or(MultiIdentityLists::Ignored))
    }

    pub async fn set_multi_identity_lists(&self, mode: MultiIdentityLists) -> Result<()> {
        self.set_setting("multi_identity_lists", Some(mode.as_str()))
            .await
    }

    /// The address the lists are read from, when the operator set one.
    pub async fn multi_identity_lists_url(&self) -> Result<Option<String>> {
        self.setting("multi_identity_lists_url").await
    }

    /// Read the lists from `url`, or from the project's address with `None`.
    pub async fn set_multi_identity_lists_url(&self, url: Option<&str>) -> Result<()> {
        if let Some(url) = url {
            let parsed = url::Url::parse(url)
                .map_err(|_| Error::InvalidClient("the lists' address must be a URL"))?;
            if parsed.scheme() != "https" {
                return Err(Error::InvalidClient("the lists' address must use https"));
            }
        }
        self.set_setting("multi_identity_lists_url", url).await
    }

    /// The last valid copy of the lists, if one was ever read.
    pub async fn held_multi_identity_list(&self) -> Result<Option<HeldList>> {
        self.setting("multi_identity_list")
            .await?
            .map(|json| serde_json::from_str(&json).map_err(|_| Error::InvalidBlob))
            .transpose()
    }

    /// Keep `list` if its version is above the one held. Returns whether it
    /// was kept: an older file, or the same one again, changes nothing.
    pub async fn offer_multi_identity_list(&self, list: &HeldList) -> Result<bool> {
        let json = serde_json::to_string(list).map_err(|_| Error::InvalidBlob)?;
        let mut tx = self.begin_write().await?;
        let held: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE name = 'multi_identity_list'")
                .fetch_optional(&mut *tx)
                .await?;
        let held_version = held
            .and_then(|json| serde_json::from_str::<HeldList>(&json).ok())
            .map(|list| list.version);
        if held_version.is_some_and(|version| version >= list.version) {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO settings (name, value) VALUES ('multi_identity_list', $1) \
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
        )
        .bind(json)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The projection of `account_id` for `client_id`, if the person made one.
    pub async fn fetch_projection(
        &self,
        account_id: Uuid,
        client_id: &str,
    ) -> Result<Option<Projection>> {
        let row = sqlx::query(
            "SELECT id, created_at, updated_at FROM projections \
             WHERE account_id = $1 AND client_id = $2",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let id: Uuid = row.try_get::<String, _>("id")?.parse()?;
        Ok(Some(Projection {
            id,
            account_id,
            client_id: client_id.to_owned(),
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            identities: self.projected_identities(account_id, id).await?,
        }))
    }

    /// Every projection of `account_id`, with the name of its service, the
    /// latest changed first.
    pub async fn projections_of_account(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<(Projection, String)>> {
        let rows = sqlx::query(
            "SELECT p.id, p.client_id, p.created_at, p.updated_at, c.name \
             FROM projections p JOIN clients c ON c.client_id = p.client_id \
             WHERE p.account_id = $1 ORDER BY p.updated_at DESC, p.client_id",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut projections = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get::<String, _>("id")?.parse()?;
            projections.push((
                Projection {
                    id,
                    account_id,
                    client_id: row.try_get("client_id")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                    identities: self.projected_identities(account_id, id).await?,
                },
                row.try_get("name")?,
            ));
        }
        Ok(projections)
    }

    async fn projected_identities(
        &self,
        account_id: Uuid,
        projection_id: Uuid,
    ) -> Result<Vec<ProjectedIdentity>> {
        let key = user_key(&self.master, &account_id)?;
        let rows = sqlx::query(
            "SELECT p.identity_id, p.appearance, p.added_at FROM projection_identities p \
             JOIN identities i ON i.id = p.identity_id \
             WHERE p.projection_id = $1 ORDER BY i.created_at, i.id",
        )
        .bind(projection_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(ProjectedIdentity {
                    identity_id: row.try_get::<String, _>("identity_id")?.parse()?,
                    appearance: row
                        .try_get::<Option<Vec<u8>>, _>("appearance")?
                        .map(|raw| dec_json::<Appearance>(&key, &raw))
                        .transpose()?
                        .unwrap_or_default(),
                    added_at: row.try_get("added_at")?,
                })
            })
            .collect()
    }

    /// The identities of `account_id` that `client_id` sees, exactly
    /// `identities` (at least one, all of the account): the projection is
    /// made the first time, an identity left out is removed, the
    /// appearance of one kept stays. The client must be in the store.
    pub async fn set_projection_identities(
        &self,
        account_id: Uuid,
        client_id: &str,
        identities: &[Uuid],
    ) -> Result<Projection> {
        if identities.is_empty() {
            return Err(Error::NotFound);
        }
        let now = now_unix();
        let mut tx = self.begin_write().await?;
        for identity in identities {
            let owned: Option<String> =
                sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 AND account_id = $2")
                    .bind(identity.to_string())
                    .bind(account_id.to_string())
                    .fetch_optional(&mut *tx)
                    .await?;
            if owned.is_none() {
                return Err(Error::NotFound);
            }
        }
        sqlx::query(
            "INSERT INTO projections (id, account_id, client_id, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $4) ON CONFLICT (account_id, client_id) DO NOTHING",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(account_id.to_string())
        .bind(client_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let id: String = sqlx::query_scalar(
            "SELECT id FROM projections WHERE account_id = $1 AND client_id = $2",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .fetch_one(&mut *tx)
        .await?;
        let kept: Vec<String> = identities.iter().map(Uuid::to_string).collect();
        let present: Vec<String> = sqlx::query_scalar(
            "SELECT identity_id FROM projection_identities WHERE projection_id = $1",
        )
        .bind(&id)
        .fetch_all(&mut *tx)
        .await?;
        for gone in present.iter().filter(|p| !kept.contains(p)) {
            sqlx::query(
                "DELETE FROM projection_identities WHERE projection_id = $1 AND identity_id = $2",
            )
            .bind(&id)
            .bind(gone)
            .execute(&mut *tx)
            .await?;
        }
        for added in kept.iter().filter(|k| !present.contains(k)) {
            sqlx::query(
                "INSERT INTO projection_identities (projection_id, identity_id, appearance, added_at) \
                 VALUES ($1, $2, NULL, $3)",
            )
            .bind(&id)
            .bind(added)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE projections SET updated_at = $1 WHERE id = $2")
            .bind(now)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.fetch_projection(account_id, client_id)
            .await?
            .ok_or(Error::NotFound)
    }

    /// Add `identity_id` to the projection of `account_id` for `client_id`,
    /// or change how it looks there. [`Error::NotFound`] when there is no
    /// such projection (one is made on the service's linking page, never
    /// from here) or no such identity.
    pub async fn put_projected_identity(
        &self,
        account_id: Uuid,
        client_id: &str,
        identity_id: Uuid,
        appearance: &Appearance,
    ) -> Result<Projection> {
        let appearance = validated(appearance)?;
        let key = user_key(&self.master, &account_id)?;
        let stored = if appearance.is_empty() {
            None
        } else {
            Some(enc_json(&key, &appearance)?)
        };
        let now = now_unix();
        let mut tx = self.begin_write().await?;
        let id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM projections WHERE account_id = $1 AND client_id = $2",
        )
        .bind(account_id.to_string())
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let id = id.ok_or(Error::NotFound)?;
        let owned: Option<String> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 AND account_id = $2")
                .bind(identity_id.to_string())
                .bind(account_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        if owned.is_none() {
            return Err(Error::NotFound);
        }
        sqlx::query(
            "INSERT INTO projection_identities (projection_id, identity_id, appearance, added_at) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (projection_id, identity_id) \
             DO UPDATE SET appearance = excluded.appearance",
        )
        .bind(&id)
        .bind(identity_id.to_string())
        .bind(stored)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE projections SET updated_at = $1 WHERE id = $2")
            .bind(now)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.fetch_projection(account_id, client_id)
            .await?
            .ok_or(Error::NotFound)
    }

    /// Take `identity_id` out of the projection. [`Error::NotFound`] when it
    /// is not in it.
    pub async fn remove_projected_identity(
        &self,
        account_id: Uuid,
        client_id: &str,
        identity_id: Uuid,
    ) -> Result<()> {
        let done = sqlx::query(
            "DELETE FROM projection_identities WHERE identity_id = $1 AND projection_id = \
             (SELECT id FROM projections WHERE account_id = $2 AND client_id = $3)",
        )
        .bind(identity_id.to_string())
        .bind(account_id.to_string())
        .bind(client_id)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(Error::NotFound);
        }
        sqlx::query(
            "UPDATE projections SET updated_at = $1 WHERE account_id = $2 AND client_id = $3",
        )
        .bind(now_unix())
        .bind(account_id.to_string())
        .bind(client_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Withdraw the projection, and everything recorded for that service
    /// about the account's identities: what they shared, and which one was
    /// last presented there. [`Error::NotFound`] when there is none.
    pub async fn delete_projection(&self, account_id: Uuid, client_id: &str) -> Result<()> {
        let mut tx = self.begin_write().await?;
        let done = sqlx::query("DELETE FROM projections WHERE account_id = $1 AND client_id = $2")
            .bind(account_id.to_string())
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Err(Error::NotFound);
        }
        sqlx::query(
            "DELETE FROM grants WHERE client_id = $1 AND identity_id IN \
             (SELECT id FROM identities WHERE account_id = $2)",
        )
        .bind(client_id)
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM client_identities WHERE account_id = $1 AND client_id = $2")
            .bind(account_id.to_string())
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
