//! The address a request comes from: what the rate limits key on, and what
//! sign-ups are counted by (`sign_ups_per_ip_per_day`). Never stored as it
//! is.
//!
//! An IPv6 address counts as its /64: that is what one subscriber is given,
//! and it holds 2^64 addresses. Keyed on the whole address, every limit
//! could be passed by changing address at each request.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{Extensions, HeaderMap, request::Parts},
};

use crate::{error::ApiError, state::AppState};

/// The first address of `x-forwarded-for` when `trust_header` (a reverse
/// proxy that overwrites it stands in front), else the TCP peer. `None`
/// when neither is known: the server was not given the peer address.
pub(crate) fn client_address(
    headers: &HeaderMap,
    extensions: &Extensions,
    trust_header: bool,
) -> Option<String> {
    // Only consulted when a trusted reverse proxy is known to set it (see
    // `AppState::trust_forwarded_for`). Otherwise an attacker could forge
    // the header to evade the limits.
    if trust_header
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        // What the proxy wrote is kept as it is when it is not an address.
        return Some(ip.parse().map_or_else(|_| ip.to_owned(), key));
    }
    // Real TCP peer address injected by
    // `into_make_service_with_connect_info::<SocketAddr>()`.
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|addr| key(addr.0.ip()))
}

/// What `ip` is counted as: itself for IPv4 (also when written inside an
/// IPv6 address), its /64 for IPv6.
fn key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let [a, b, c, d, ..] = v6.segments();
                format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        },
    }
}

/// What a request with no known address is keyed on: all such requests
/// share it. In production the server wires `ConnectInfo<SocketAddr>`, so
/// this does not happen; tests (oneshot) and misconfigured servers do.
pub(crate) const UNKNOWN: &str = "0.0.0.0";

/// The address of the request, as the rate limits see it.
pub struct ClientAddress(pub String);

impl FromRequestParts<Arc<AppState>> for ClientAddress {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            client_address(&parts.headers, &parts.extensions, state.trust_forwarded_for)
                .unwrap_or_else(|| UNKNOWN.to_owned()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(value: &'static str) -> Option<String> {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().unwrap());
        client_address(&headers, &Extensions::new(), true)
    }

    #[test]
    fn an_ipv6_address_counts_as_its_64() {
        assert_eq!(
            forwarded("2001:db8:1:2:aaaa:bbbb:cccc:dddd").as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_eq!(
            forwarded("2001:db8:1:2::1"),
            forwarded("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        assert_ne!(forwarded("2001:db8:1:2::1"), forwarded("2001:db8:1:3::1"));
    }

    #[test]
    fn an_ipv4_address_counts_as_itself_however_it_is_written() {
        assert_eq!(forwarded("203.0.113.7").as_deref(), Some("203.0.113.7"));
        assert_eq!(
            forwarded("::ffff:203.0.113.7").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            forwarded("203.0.113.7, 10.0.0.1").as_deref(),
            Some("203.0.113.7")
        );
    }

    #[test]
    fn the_peer_address_is_keyed_the_same_way() {
        let mut extensions = Extensions::new();
        extensions.insert(ConnectInfo(SocketAddr::from((
            "2001:db8:1:2:3:4:5:6".parse::<Ipv6Addr>().unwrap(),
            443,
        ))));
        // A header nobody was told to trust is not read.
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.7".parse().unwrap());
        assert_eq!(
            client_address(&headers, &extensions, false).as_deref(),
            Some("2001:db8:1:2::/64")
        );
    }

    #[test]
    fn what_is_not_an_address_is_kept_as_written() {
        assert_eq!(forwarded("unknown").as_deref(), Some("unknown"));
    }
}
