//! Host and Origin checks shared by the saved-hosts UI and `mcp-http`.
//!
//! A browser DNS-rebinding attack points a name the attacker controls at this
//! process and sends that name in `Host`. IP literals and `localhost` are
//! accepted; other DNS names are not. The bearer token is still required.

use std::net::IpAddr;

/// `Host` is acceptable for this listener.
///
/// A missing port is treated as port 80 (plain HTTP default). Loopback names
/// are always allowed. A specific bind address allows that address. A wildcard
/// bind (`0.0.0.0` / `::`) allows any IP literal on the same port.
pub fn host_allowed(header: &str, bind: IpAddr, port: u16) -> bool {
    host_allowed_with_default_port(header, bind, port, 80)
}

/// Like [`host_allowed`], but `default_port` is the port a client omits.
/// Plain HTTP uses 80. HTTPS uses 443.
pub fn host_allowed_with_default_port(
    header: &str,
    bind: IpAddr,
    port: u16,
    default_port: u16,
) -> bool {
    let Some((name, hdr_port)) = split_host_header(header.trim()) else {
        return false;
    };
    match hdr_port {
        Some(p) if p == port => {}
        None if port == default_port => {}
        _ => return false,
    }
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(ip) = name.parse::<IpAddr>() else {
        return false;
    };
    if ip.is_loopback() {
        return true;
    }
    match bind {
        IpAddr::V4(v4) if v4.is_unspecified() => true,
        IpAddr::V6(v6) if v6.is_unspecified() => true,
        specific => ip == specific,
    }
}

fn split_host_header(header: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = header.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => None,
            p if p.starts_with(':') => Some(p[1..].parse().ok()?),
            _ => return None,
        };
        return Some((addr, port));
    }
    match header.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            Some((host, Some(port.parse().ok()?)))
        }
        _ => Some((header, None)),
    }
}

/// Browser `Origin` for the plain-HTTP saved-hosts page.
pub fn origin_allowed(origin: &str, bind: IpAddr, port: u16) -> bool {
    origin_allowed_for_scheme(origin, bind, port, "http", 80)
}

/// `Origin` must use `scheme` and a host this listener accepts.
/// A path (`https://host/x`) is refused. Comparison of the scheme is
/// case-sensitive, matching the historical UI check.
pub fn origin_allowed_for_scheme(
    origin: &str,
    bind: IpAddr,
    port: u16,
    scheme: &str,
    default_port: u16,
) -> bool {
    let prefix = format!("{scheme}://");
    let Some(rest) = origin.trim().strip_prefix(&prefix) else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    host_allowed_with_default_port(rest, bind, port, default_port)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
