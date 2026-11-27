use axum::{
    extract::ConnectInfo,
    http::{header, request::Parts, HeaderMap, HeaderValue},
};
use maskd_core::UpstreamConfig;
use std::net::{IpAddr, SocketAddr};

pub(crate) const FORWARDING_HEADERS: [&str; 3] = ["x-forwarded-for", "x-real-ip", "forwarded"];

pub(crate) fn resolve(parts: &Parts, config: &UpstreamConfig) -> Option<IpAddr> {
    if !config.forward_client_ip {
        return None;
    }
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()?
        .0
        .ip()
        .to_canonical();
    let is_trusted = |ip: &IpAddr| config.trusted_proxies.iter().any(|net| net.contains(ip));
    if !is_trusted(&peer) {
        return Some(peer);
    }
    let headers = &parts.headers;
    if headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim().eq_ignore_ascii_case("x-forwarded-for"))
    {
        return Some(peer);
    }

    let mut client = peer;
    for header in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = header.to_str() else {
            return Some(peer);
        };
        for hop in value.rsplit(',') {
            let hop = hop.trim();
            let Ok(ip) = hop
                .parse::<IpAddr>()
                .or_else(|_| hop.parse::<SocketAddr>().map(|addr| addr.ip()))
            else {
                return Some(peer);
            };
            client = ip.to_canonical();
            if !is_trusted(&client) {
                return Some(client);
            }
        }
    }
    Some(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[test]
    fn uses_the_connection_unless_the_peer_can_supply_the_forwarded_chain() {
        let (mut parts, _) = Request::builder()
            .header("x-forwarded-for", "198.51.100.5, malformed")
            .body(())
            .unwrap()
            .into_parts();
        let mut config = UpstreamConfig {
            forward_client_ip: true,
            trusted_proxies: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(resolve(&parts, &config), None);

        for peer in ["198.51.100.9:1234", "192.0.2.10:1234"] {
            let peer: SocketAddr = peer.parse().unwrap();
            parts.extensions.insert(ConnectInfo(peer));
            assert_eq!(resolve(&parts, &config), Some(peer.ip()));
        }

        parts
            .headers
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.5"));
        parts.headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Forwarded-For"),
        );
        assert_eq!(
            resolve(&parts, &config),
            Some("192.0.2.10".parse().unwrap())
        );

        config.forward_client_ip = false;
        assert_eq!(resolve(&parts, &config), None);
        set_headers(&mut parts.headers, None);
        assert!(!parts.headers.contains_key("x-forwarded-for"));
    }
}

pub(crate) fn set_headers(headers: &mut HeaderMap, client: Option<IpAddr>) {
    for name in FORWARDING_HEADERS.into_iter().chain([
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "cf-pseudo-ipv4",
        "true-client-ip",
        "x-client-ip",
        "x-original-forwarded-for",
    ]) {
        headers.remove(name);
    }
    if let Some(ip) = client {
        let value: HeaderValue = ip.to_string().parse().expect("IP address is ASCII");
        headers.insert("x-forwarded-for", value.clone());
        headers.insert("x-real-ip", value);
        let forwarded = match ip {
            IpAddr::V4(v4) => format!("for={v4}"),
            IpAddr::V6(v6) => format!("for=\"[{v6}]\""),
        };
        headers.insert(
            "forwarded",
            forwarded.parse().expect("Forwarded value is ASCII"),
        );
    }
}
