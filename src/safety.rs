use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use crate::models::{ItemCodeCatalog, MasterSubmission};
use crate::template::validate_submission;

// NOTE: RFC 5737 TEST-NET documentation CIDRs (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24) are intentionally NOT blocked so deterministic mock OSINT
// fixtures (which use 198.51.100.42 and 203.0.113.55/77/88/99) remain testable.
static BLOCKED_IPV4_CIDRS: LazyLock<Vec<Ipv4Net>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]
    .into_iter()
    .map(|cidr| cidr.parse::<Ipv4Net>().expect("valid IPv4 CIDR"))
    .collect()
});

static BLOCKED_IPV6_CIDRS: LazyLock<Vec<Ipv6Net>> = LazyLock::new(|| {
    ["::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8"]
        .into_iter()
        .map(|cidr| cidr.parse::<Ipv6Net>().expect("valid IPv6 CIDR"))
        .collect()
});

const PARKED_NS_MARKERS: [&str; 9] = [
    "park-my-domain.net",
    "afternic.com",
    "sedoparking.com",
    "parkingcrew.net",
    "bodis.com",
    "dan.com",
    "above.com",
    "hugedomains.com",
    "domainparking",
];

const PARKED_SERVER_MARKERS: [&str; 3] = ["parkingserver", "sedoparking", "bodis"];

const PARKED_BODY_MARKERS: [&str; 11] = [
    "this domain is for sale",
    "domain is for sale",
    "for sale",
    "domain parked",
    "parked by",
    "park-my-domain.net",
    "sedoparking",
    "parkingcrew",
    "bodis.com",
    "afternic.com",
    "buy this domain",
];

const R4_FORBIDDEN_PATH_SEGMENTS: [&str; 14] = [
    "/.env",
    "/.git",
    "/wp-admin",
    "/wp-login",
    "/admin",
    "/phpmyadmin",
    "/adminer",
    "/api/delete",
    "/shell",
    "/telescope",
    "/horizon",
    ".sql",
    ".bak",
    "/cgi-bin/",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SafetyError {
    #[error("Unsupported outbound URL scheme: '{0}' (only http/https allowed)")]
    UnsupportedScheme(String),
    #[error("Outbound URL must not contain embedded credentials")]
    EmbeddedCredentials,
    #[error("Outbound URL is missing a valid host")]
    MissingHost,
    #[error("Outbound hostname '{0}' is blocked by SSRF guard")]
    BlockedHostname(String),
    #[error("IP literal target '{0}' is blocked by SSRF guard")]
    IpLiteralRejected(String),
    #[error("Resolved IP '{ip}' is in a blocked private/loopback/link-local/reserved range")]
    SsrfBlockedIp { ip: IpAddr },
    #[error("Path '{0}' is forbidden under R4 strict passive read-only policy")]
    ForbiddenPath(String),
    #[error("HTTP method '{0}' is forbidden under R4 strict passive read-only policy")]
    ForbiddenMethod(String),
    #[error("DNS resolution failed for '{0}'")]
    DnsResolutionFailed(String),
    #[error("DNS resolution returned no IP addresses for '{0}'")]
    DnsEmptyResult(String),
}

pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    BLOCKED_IPV4_CIDRS.iter().any(|net| net.contains(&ip))
}

pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if BLOCKED_IPV6_CIDRS.iter().any(|net| net.contains(&ip)) {
        return true;
    }
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped_v4);
    }
    if let Some(compat_v4) = ip.to_ipv4() {
        return is_blocked_ipv4(compat_v4);
    }
    false
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

pub fn filter_blocked_ips(ips: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    ips.into_iter().filter(|ip| is_blocked_ip(*ip)).collect()
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    h == "localhost"
        || h.ends_with(".localhost")
        || h == "localhost.localdomain"
        || h.ends_with(".localhost.localdomain")
        || h == "local"
        || h.ends_with(".local")
        || h == "internal"
        || h.ends_with(".internal")
        || h == "onion"
        || h.ends_with(".onion")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MockLoopbackEntry {
    scheme: String,
    host: String,
    port: u16,
    path_prefix: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MockLoopbackAllowlist {
    allow_mock_loopback: bool,
    entries: Vec<MockLoopbackEntry>,
}

fn normalize_host_for_allowlist(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(
        host.trim()
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase(),
    )
}

fn normalize_path_prefix(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

impl MockLoopbackAllowlist {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn from_urls<'a>(
        allow_mock_loopback: bool,
        urls: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        if !allow_mock_loopback {
            return Self::disabled();
        }

        let mut entries = Vec::new();
        for raw in urls {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(parsed) = Url::parse(trimmed) {
                let scheme = parsed.scheme().to_ascii_lowercase();
                if scheme != "http" && scheme != "https" {
                    continue;
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    continue;
                }
                let Some(host) = normalize_host_for_allowlist(&parsed) else {
                    continue;
                };
                let Some(port) = parsed.port_or_known_default() else {
                    continue;
                };
                let path_prefix = normalize_path_prefix(parsed.path());
                entries.push(MockLoopbackEntry {
                    scheme,
                    host,
                    port,
                    path_prefix,
                });
            }
        }

        Self {
            allow_mock_loopback: true,
            entries,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.allow_mock_loopback
    }

    pub fn is_allowed_mock_url(&self, url: &Url) -> bool {
        if !self.allow_mock_loopback {
            return false;
        }
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return false;
        }
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        let Some(host) = normalize_host_for_allowlist(url) else {
            return false;
        };
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        let path = url.path();

        self.entries.iter().any(|entry| {
            if entry.scheme != scheme || entry.host != host || entry.port != port {
                return false;
            }
            if entry.path_prefix == "/" {
                true
            } else {
                path == entry.path_prefix
                    || path
                        .strip_prefix(&entry.path_prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
            }
        })
    }
}

pub fn validate_outbound_url(
    url: &Url,
    allowlist: Option<&MockLoopbackAllowlist>,
) -> Result<(), SafetyError> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(SafetyError::UnsupportedScheme(url.scheme().to_string()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SafetyError::EmbeddedCredentials);
    }

    let host = url.host().ok_or(SafetyError::MissingHost)?;

    if allowlist.is_some_and(|a| a.is_allowed_mock_url(url)) {
        return Ok(());
    }

    match host {
        Host::Ipv4(v4) => {
            let _ = v4;
            Err(SafetyError::IpLiteralRejected(host.to_string()))
        }
        Host::Ipv6(v6) => {
            let _ = v6;
            Err(SafetyError::IpLiteralRejected(host.to_string()))
        }
        Host::Domain(dom) => {
            if is_blocked_hostname(dom) {
                return Err(SafetyError::BlockedHostname(dom.to_string()));
            }
            Ok(())
        }
    }
}

pub fn validate_doh_ips(ips: &[IpAddr]) -> Result<(), SafetyError> {
    for &ip in ips {
        if is_blocked_ip(ip) {
            return Err(SafetyError::SsrfBlockedIp { ip });
        }
    }
    Ok(())
}

pub async fn resolve_and_validate_host(host: &str, port: u16) -> Result<Vec<IpAddr>, SafetyError> {
    let trimmed = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if is_blocked_hostname(trimmed) {
        return Err(SafetyError::BlockedHostname(trimmed.to_string()));
    }

    let addrs = tokio::net::lookup_host((trimmed, port))
        .await
        .map_err(|_| SafetyError::DnsResolutionFailed(trimmed.to_string()))?;

    let mut ips = Vec::new();
    let mut seen = HashSet::new();
    for addr in addrs {
        let ip = addr.ip();
        if is_blocked_ip(ip) {
            return Err(SafetyError::SsrfBlockedIp { ip });
        }
        if seen.insert(ip) {
            ips.push(ip);
        }
    }

    if ips.is_empty() {
        return Err(SafetyError::DnsEmptyResult(trimmed.to_string()));
    }

    Ok(ips)
}

#[derive(Debug, Clone, Default)]
pub struct DomainHealthInput<'a> {
    pub doh_status: Option<u16>,
    pub a_records: &'a [String],
    pub aaaa_records: &'a [String],
    pub ns_records: &'a [String],
    pub rdap_not_found: bool,
    pub http_status: Option<u16>,
    pub server_header: Option<&'a str>,
    pub body_snippet_lower: Option<&'a str>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainHealthAssessment {
    pub is_nxdomain: bool,
    pub is_parked: bool,
    pub is_dead_or_unresolvable: bool,
    pub safety_flags: Vec<String>,
    pub warning_status: Option<String>,
    pub reasons: Vec<String>,
}

pub fn assess_domain_health(input: &DomainHealthInput<'_>) -> DomainHealthAssessment {
    let mut out = DomainHealthAssessment::default();

    let no_ips = input.a_records.is_empty() && input.aaaa_records.is_empty();
    let is_nxdomain = input.doh_status == Some(3) || (input.rdap_not_found && no_ips);
    if is_nxdomain {
        out.is_nxdomain = true;
        out.safety_flags.push("nxdomain".to_string());
        out.warning_status = Some("warning_nxdomain".to_string());
        out.reasons
            .push("DNS/RDAP indicates NXDOMAIN (domain does not resolve)".to_string());
    } else if input.doh_status == Some(0)
        && no_ips
        && input.ns_records.is_empty()
        && input.http_status.is_none()
    {
        out.is_dead_or_unresolvable = true;
        out.safety_flags.push("dns_no_records".to_string());
        out.reasons
            .push("DNS returned NOERROR with empty A/AAAA/NS records".to_string());
    }

    let ns_parked = input.ns_records.iter().any(|ns| {
        let lower = ns.trim().trim_end_matches('.').to_ascii_lowercase();
        PARKED_NS_MARKERS
            .iter()
            .any(|marker| lower == *marker || lower.ends_with(&format!(".{marker}")) || lower.contains(marker))
    });

    let server_parked = input.server_header.is_some_and(|srv| {
        let lower = srv.to_ascii_lowercase();
        PARKED_SERVER_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    });

    let body_parked = input.body_snippet_lower.is_some_and(|body| {
        PARKED_BODY_MARKERS
            .iter()
            .any(|marker| body.contains(marker))
    });

    if ns_parked || server_parked || body_parked {
        out.is_parked = true;
        out.safety_flags.push("parked".to_string());
        if out.warning_status.is_none() {
            out.warning_status = Some("warning_parked".to_string());
        }
        out.reasons
            .push("Domain matches parked/for-sale nameserver, server banner, or page markers".to_string());
    }

    out
}

pub fn merge_safety_flags(base: &[String], extra: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    for flag in base.iter().chain(extra.iter()) {
        let trimmed = flag.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            merged.push(trimmed.to_string());
        }
    }
    merged
}

pub fn is_r4_allowed_method(method: &reqwest::Method) -> bool {
    matches!(*method, reqwest::Method::GET | reqwest::Method::HEAD)
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_path_for_r4(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        let mapped = if ch == '\\' { '/' } else { ch };
        if mapped == '/' {
            if !prev_slash {
                normalized.push('/');
                prev_slash = true;
            }
        } else {
            prev_slash = false;
            normalized.push(mapped.to_ascii_lowercase());
        }
    }
    normalized
}

fn has_r4_forbidden_segment(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    R4_FORBIDDEN_PATH_SEGMENTS
        .iter()
        .any(|forbidden| lower.contains(forbidden))
}

pub fn is_r4_safe_probe_path(path: &str) -> bool {
    let path_without_query = path.split(['?', '#']).next().unwrap_or(path);
    if has_r4_forbidden_segment(path_without_query)
        || has_r4_forbidden_segment(&normalize_path_for_r4(path_without_query))
    {
        return false;
    }

    let mut current = path_without_query.to_string();
    for _ in 0..3 {
        let decoded = percent_decode_once(&current);
        if has_r4_forbidden_segment(&decoded)
            || has_r4_forbidden_segment(&normalize_path_for_r4(&decoded))
        {
            return false;
        }
        if decoded == current {
            break;
        }
        current = decoded;
    }

    true
}

pub fn validate_r4_request(method: &reqwest::Method, path: &str) -> Result<(), SafetyError> {
    if !is_r4_allowed_method(method) {
        return Err(SafetyError::ForbiddenMethod(method.to_string()));
    }
    if !is_r4_safe_probe_path(path) {
        return Err(SafetyError::ForbiddenPath(path.to_string()));
    }
    Ok(())
}

pub fn enforce_r4_submission_invariants(sub: &mut MasterSubmission) {
    sub.dossier_data
        .akses_lebih_dalam_dan_info_sensitif
        .deep_write
        .terbukti = false;
}

pub fn validate_r4_submission(sub: &MasterSubmission, catalog: &ItemCodeCatalog) -> Vec<String> {
    validate_submission(sub, catalog)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_cgnat_linklocal_ula_and_allows_rfc5737_testnet() {
        // Blocked IPv4 ranges
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.0.1.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.50",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.50",
            "::127.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected blocked IP {blocked}");
        }

        // Allowed public + RFC 5737 TEST-NET CIDRs
        for allowed in [
            "192.0.2.10",
            "198.51.100.42",
            "203.0.113.55",
            "203.0.113.77",
            "203.0.113.88",
            "203.0.113.99",
            "172.67.182.126",
            "104.21.56.88",
            "1.1.1.1",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected allowed IP {allowed}");
        }
    }

    #[test]
    fn outbound_url_guard_rejects_obfuscated_ips_and_scopes_mock_loopback() {
        let allowlist = MockLoopbackAllowlist::from_urls(
            true,
            [
                "http://127.0.0.1:45555/dns-query",
                "http://127.0.0.1:45555/rdap/domain",
                "http://127.0.0.1:45555/target",
            ],
        );

        // Configured mock endpoints allowed
        assert!(validate_outbound_url(
            &Url::parse("http://127.0.0.1:45555/dns-query?name=ketat.com&type=A").unwrap(),
            Some(&allowlist)
        )
        .is_ok());
        assert!(validate_outbound_url(
            &Url::parse("http://127.0.0.1:45555/rdap/domain/ketat.com").unwrap(),
            Some(&allowlist)
        )
        .is_ok());
        assert!(validate_outbound_url(
            &Url::parse("http://127.0.0.1:45555/target/ketat.com/").unwrap(),
            Some(&allowlist)
        )
        .is_ok());

        // Different path, port, or host on loopback MUST be blocked even when allowlist is enabled
        for evil in [
            "http://127.0.0.1:45555/admin",
            "http://127.0.0.1:45555/target-evil/x",
            "http://127.0.0.1:8080/target/ketat.com/",
            "http://localhost:45555/target/ketat.com/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://169.254.169.254/latest/meta-data",
            "https://sub.localhost.localdomain/",
            "https://printer.local/",
            "https://meta.internal/",
            "http://hidden777.onion/",
            "ftp://example.com/",
            "https://user:pass@example.com/",
        ] {
            let parsed = Url::parse(evil).unwrap();
            assert!(
                validate_outbound_url(&parsed, Some(&allowlist)).is_err(),
                "expected SSRF block for {evil}"
            );
        }
    }

    #[test]
    fn parked_and_nxdomain_and_r4_helpers_work() {
        let parked = assess_domain_health(&DomainHealthInput {
            doh_status: Some(0),
            a_records: &["157.90.33.73".to_string()],
            ns_records: &["ns1.park-my-domain.net".to_string()],
            server_header: Some("ParkingServer/1.0"),
            body_snippet_lower: Some("this domain is for sale - parked by ns1.park-my-domain.net"),
            ..Default::default()
        });
        assert!(parked.is_parked);
        assert!(!parked.is_nxdomain);
        assert!(parked.safety_flags.contains(&"parked".to_string()));
        assert_eq!(parked.warning_status.as_deref(), Some("warning_parked"));

        let nxd = assess_domain_health(&DomainHealthInput {
            doh_status: Some(3),
            rdap_not_found: true,
            ..Default::default()
        });
        assert!(nxd.is_nxdomain);
        assert!(nxd.safety_flags.contains(&"nxdomain".to_string()));
        assert_eq!(nxd.warning_status.as_deref(), Some("warning_nxdomain"));

        assert!(is_r4_allowed_method(&reqwest::Method::GET));
        assert!(is_r4_allowed_method(&reqwest::Method::HEAD));
        assert!(!is_r4_allowed_method(&reqwest::Method::POST));
        assert!(!is_r4_allowed_method(&reqwest::Method::DELETE));

        assert!(is_r4_safe_probe_path("/"));
        assert!(is_r4_safe_probe_path("/slot-gacor/index.html"));
        assert!(is_r4_safe_probe_path("/slot-gacor/100%25-bonus"));
        assert!(is_r4_safe_probe_path("/myadmin303/promo"));
        for bad_path in [
            "/.env",
            "/.git/config",
            "/wp-admin",
            "/wp-login.php",
            "/admin",
            "/phpmyadmin",
            "/api/delete",
            "/shell",
            "/%61dmin",
            "/%2eenv",
            "/%2egit/config",
            "/%2561dmin",
            "/%252561dmin",
            "/wp-%61dmin",
            "/%2fadmin",
            "//admin",
            "\\admin",
            "/%5cadmin",
            "/%2e%2e/admin",
        ] {
            assert!(!is_r4_safe_probe_path(bad_path), "should block {bad_path}");
        }
    }
}
