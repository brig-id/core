//! The account's projections (spec `model.md` §4–§5, `protocol.md` §6):
//! what each multi-identity service sees of it. A projection is made on the
//! service's linking page; from here the person changes it, one service at a
//! time, or withdraws it.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use brigid_store::{Appearance, Error as StoreError, Projection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::ApiError, session::Onboarded, state::AppState};

/// One identity of a projection, as the person sees it.
#[derive(Debug, Serialize)]
pub struct ProjectedView {
    pub identity_id: Uuid,
    /// What the service sees: the appearance set for it, or else the
    /// identity's own.
    pub name: String,
    pub logo: String,
    pub color: String,
    /// What was changed for that service; an absent field is the identity's
    /// own.
    pub appearance: Appearance,
    /// Unix seconds.
    pub added_at: i64,
}

/// What one multi-identity service sees of the account.
#[derive(Debug, Serialize)]
pub struct ProjectionView {
    pub client_id: String,
    /// The name it is registered or describes itself under.
    pub name: String,
    /// For a service that describes itself: the host of its `client_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The address of its own settings, if it declares one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manage_uri: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    pub identities: Vec<ProjectedView>,
}

fn map_store(e: StoreError) -> ApiError {
    match e {
        StoreError::InvalidIdentity(err) => ApiError::BadRequest(err.to_string()),
        StoreError::NotFound => ApiError::NotFound,
        other => crate::error::from_store(other),
    }
}

async fn view(
    state: &AppState,
    account_id: Uuid,
    projection: Projection,
    name: String,
) -> Result<ProjectionView, ApiError> {
    let client = state
        .store
        .fetch_client(&projection.client_id)
        .await
        .map_err(map_store)?;
    let host = client
        .as_ref()
        .filter(|c| c.described())
        .and_then(|c| url::Url::parse(&c.client_id).ok())
        .and_then(|url| url.host_str().map(str::to_owned));
    let mut identities = Vec::with_capacity(projection.identities.len());
    for projected in projection.identities {
        let Some(identity) = state
            .store
            .fetch_identity(account_id, projected.identity_id)
            .await
            .map_err(map_store)?
        else {
            continue;
        };
        let (name, logo, color) = projected.appearance.of(&identity);
        identities.push(ProjectedView {
            identity_id: projected.identity_id,
            name: name.to_owned(),
            logo: logo.to_owned(),
            color: color.to_owned(),
            appearance: projected.appearance.clone(),
            added_at: projected.added_at,
        });
    }
    Ok(ProjectionView {
        client_id: projection.client_id,
        name,
        host,
        manage_uri: client.and_then(|c| c.manage_uri),
        created_at: projection.created_at,
        updated_at: projection.updated_at,
        identities,
    })
}

/// `GET /account/projections`: every projection of the account, the latest
/// changed first.
pub async fn list(
    State(state): State<Arc<AppState>>,
    Onboarded(session): Onboarded,
) -> Result<impl IntoResponse, ApiError> {
    let account_id = session.account.id;
    let projections = state
        .store
        .projections_of_account(account_id)
        .await
        .map_err(map_store)?;
    let mut views = Vec::with_capacity(projections.len());
    for (projection, name) in projections {
        views.push(view(&state, account_id, projection, name).await?);
    }
    Ok(Json(views))
}

/// The appearance of an identity for one service. An empty or absent field
/// is the identity's own: sending all three empty takes it back as it is in
/// brig·id.
#[derive(Debug, Default, Deserialize)]
pub struct AppearanceRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
}

/// `PUT /account/projections/{client_id}/identities/{identity_id}`: add the
/// identity to the projection, or change how it looks there.
pub async fn put_identity(
    State(state): State<Arc<AppState>>,
    Onboarded(session): Onboarded,
    Path((client_id, identity_id)): Path<(String, Uuid)>,
    body: Option<Json<AppearanceRequest>>,
) -> Result<impl IntoResponse, ApiError> {
    let account_id = session.account.id;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let appearance = Appearance {
        name: body.name,
        logo: body.logo,
        color: body.color,
    };
    let projection = state
        .store
        .put_projected_identity(account_id, &client_id, identity_id, &appearance)
        .await
        .map_err(map_store)?;
    let name = state
        .store
        .fetch_client(&client_id)
        .await
        .map_err(map_store)?
        .map(|c| c.name)
        .unwrap_or_default();
    Ok(Json(view(&state, account_id, projection, name).await?))
}

/// `DELETE /account/projections/{client_id}/identities/{identity_id}`: the
/// service no longer sees that identity.
pub async fn remove_identity(
    State(state): State<Arc<AppState>>,
    Onboarded(session): Onboarded,
    Path((client_id, identity_id)): Path<(String, Uuid)>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .store
        .remove_projected_identity(session.account.id, &client_id, identity_id)
        .await
        .map_err(map_store)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /account/projections/{client_id}`: withdraw the projection and
/// everything recorded for that service. What it already received stays
/// with it.
pub async fn withdraw(
    State(state): State<Arc<AppState>>,
    Onboarded(session): Onboarded,
    Path(client_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .store
        .delete_projection(session.account.id, &client_id)
        .await
        .map_err(map_store)?;
    Ok(StatusCode::NO_CONTENT)
}
