use std::collections::{BTreeMap, HashSet};
use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use regex::Regex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use url::Url;

use crate::models::{CheckMode, FilteredRecord, MasterSubmission};
use crate::safety::{
    DomainHealthInput, MockLoopbackAllowlist, SafetyError, assess_domain_health,
    enforce_r4_submission_invariants, is_blocked_hostname, is_blocked_ip, is_r4_allowed_method,
    is_r4_safe_probe_path, merge_safety_flags, resolve_and_validate_host, validate_doh_ips,
    validate_outbound_url,
};
use crate::template::{build_submission_with_timestamp, current_wib_timestamp};

pub const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";
pub const DEFAULT_RDAP_URL: &str = "https://rdap.org/domain";
pub const DEFAULT_CONCURRENCY: usize = 10;
pub const DEFAULT_TIMEOUT_MS: u64 = 4500;
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_MAX_BODY_BYTES: usize = 262_144; // 256 KiB

static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex must compile")
});
static GA_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,4})\b").expect("GA regex must compile")
});
static GTM_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bGTM-[A-Z0-9]{4,10}\b").expect("GTM regex must compile")
});
static ADSENSE_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bca-pub-\d{10,20}\b").expect("AdSense regex must compile")
});
static META_PIXEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"fbq\(\s*['"]init['"]\s*,\s*['"](\d{8,20})['"]"#)
        .expect("Meta pixel regex must compile")
});

const PASSIVE_JUDOL_KEYWORDS: [&str; 13] = [
    "slot gacor",
    "maxwin",
    "pasaran togel",
    "togel",
    "rtp",
    "sbobet",
    "link alternatif",
    "deposit",
    "withdraw",
    "qris",
    "pragmatic",
    "jackpot",
    "kakek zeus",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsintConfig {
    pub doh_url: Option<String>,
    pub rdap_url: Option<String>,
    pub http_base_url: Option<String>,
    pub allow_mock_loopback: bool,
    pub max_concurrency: usize,
    pub per_target_timeout_ms: u64,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
}

impl Default for OsintConfig {
    fn default() -> Self {
        Self {
            doh_url: Some(DEFAULT_DOH_URL.to_string()),
            rdap_url: Some(DEFAULT_RDAP_URL.to_string()),
            http_base_url: None,
            allow_mock_loopback: false,
            max_concurrency: DEFAULT_CONCURRENCY,
            per_target_timeout_ms: DEFAULT_TIMEOUT_MS,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

fn parse_optional_endpoint_env(var_name: &str, default_val: Option<&str>) -> Option<String> {
    match std::env::var(var_name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                default_val.map(ToOwned::to_owned)
            } else if trimmed.eq_ignore_ascii_case("none")
                || trimmed.eq_ignore_ascii_case("disabled")
            {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(_) => default_val.map(ToOwned::to_owned),
    }
}

impl OsintConfig {
    pub fn from_env() -> Self {
        let doh_url = parse_optional_endpoint_env("H303_OSINT_DOH_URL", Some(DEFAULT_DOH_URL));
        let rdap_url = parse_optional_endpoint_env("H303_OSINT_RDAP_URL", Some(DEFAULT_RDAP_URL));
        let http_base_url = parse_optional_endpoint_env("H303_OSINT_HTTP_BASE_URL", None);
        let allow_mock_loopback = std::env::var("H303_OSINT_ALLOW_MOCK_LOOPBACK")
            .ok()
            .is_some_and(|v| {
                let t = v.trim();
                t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
            });

        Self {
            doh_url,
            rdap_url,
            http_base_url,
            allow_mock_loopback,
            ..Self::default()
        }
    }

    pub fn with_mock_endpoints(
        doh_url: Option<String>,
        rdap_url: Option<String>,
        http_base_url: Option<String>,
    ) -> Self {
        Self {
            doh_url,
            rdap_url,
            http_base_url,
            allow_mock_loopback: true,
            ..Self::default()
        }
    }

    pub fn build_allowlist(&self) -> MockLoopbackAllowlist {
        let urls: Vec<&str> = [
            self.doh_url.as_deref(),
            self.rdap_url.as_deref(),
            self.http_base_url.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        MockLoopbackAllowlist::from_urls(self.allow_mock_loopback, urls)
    }

    pub fn build_doh_allowlist(&self) -> MockLoopbackAllowlist {
        MockLoopbackAllowlist::from_urls(self.allow_mock_loopback, self.doh_url.as_deref())
    }

    pub fn build_rdap_allowlist(&self) -> MockLoopbackAllowlist {
        MockLoopbackAllowlist::from_urls(self.allow_mock_loopback, self.rdap_url.as_deref())
    }

    pub fn build_http_allowlist(&self) -> MockLoopbackAllowlist {
        MockLoopbackAllowlist::from_urls(self.allow_mock_loopback, self.http_base_url.as_deref())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OsintObservation {
    pub seed_domain: String,
    pub doh_status: Option<u16>,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ip_publik: Vec<String>,
    pub ns_records: Vec<String>,
    pub mx_records: Vec<String>,
    pub txt_records: Vec<String>,
    pub nameservers: Vec<String>,
    pub registrar: String,
    pub whois_created_at: Option<String>,
    pub whois_updated_at: Option<String>,
    pub http_status: Option<u16>,
    pub http_headers_ringkas: String,
    pub tls: bool,
    pub detected_waf: Option<String>,
    pub has_hsts: bool,
    pub has_csp: bool,
    pub has_xfo: bool,
    pub has_xcto: bool,
    pub x_powered_by: Option<String>,
    pub server_header: Option<String>,
    pub page_title: Option<String>,
    pub judol_keywords: Vec<String>,
    pub google_analytics_id: Option<String>,
    pub google_tag_manager_id: Option<String>,
    pub google_adsense_id: Option<String>,
    pub meta_pixel_id: Option<String>,
    pub redirect_chain: Vec<Value>,
    pub redirect_limit_reached: bool,
    pub nxdomain: bool,
    pub is_parked: bool,
    pub ssrf_blocked: bool,
    pub r4_blocked: bool,
    pub timed_out: bool,
    pub safety_flags: Vec<String>,
    pub warning_status: Option<String>,
    pub tools_used: Vec<String>,
    pub errors: Vec<String>,
    pub doh_queried: bool,
    pub rdap_queried: bool,
    pub http_queried: bool,
}

impl OsintObservation {
    pub fn has_live_verification(&self) -> bool {
        self.http_status.is_some()
            || !self.ip_publik.is_empty()
            || !self.registrar.is_empty()
            || self.nxdomain
    }
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: Option<u16>,
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohAnswer>>,
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct RdapResponse {
    #[serde(default)]
    events: Vec<RdapEvent>,
    #[serde(default)]
    nameservers: Vec<RdapNameserver>,
    #[serde(default)]
    entities: Vec<RdapEntity>,
}

#[derive(Debug, Deserialize)]
struct RdapEvent {
    #[serde(rename = "eventAction", default)]
    event_action: String,
    #[serde(rename = "eventDate")]
    event_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RdapNameserver {
    #[serde(rename = "ldhName", default)]
    ldh_name: String,
}

#[derive(Debug, Deserialize)]
struct RdapEntity {
    #[serde(default)]
    roles: Vec<String>,
    #[serde(rename = "vcardArray")]
    vcard_array: Option<Value>,
}

#[derive(Debug, Clone, Default)]
struct SsrfSafeDnsResolver {
    allowed_mock_hosts: HashSet<String>,
}

impl SsrfSafeDnsResolver {
    fn from_config(config: &OsintConfig) -> Self {
        let mut allowed_mock_hosts = HashSet::new();
        if config.allow_mock_loopback {
            for raw in [
                config.doh_url.as_deref(),
                config.rdap_url.as_deref(),
                config.http_base_url.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(parsed) = Url::parse(raw.trim())
                    && let Some(host) = parsed.host_str()
                {
                    let clean = host
                        .trim()
                        .trim_end_matches('.')
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_ascii_lowercase();
                    if !clean.is_empty() {
                        allowed_mock_hosts.insert(clean);
                    }
                }
            }
        }
        Self { allowed_mock_hosts }
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name
            .as_str()
            .trim()
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let is_allowed_mock_host = self.allowed_mock_hosts.contains(&host);

        Box::pin(async move {
            if !is_allowed_mock_host && is_blocked_hostname(&host) {
                return Err(Box::new(SafetyError::BlockedHostname(host))
                    as Box<dyn StdError + Send + Sync>);
            }

            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| {
                    Box::new(SafetyError::DnsResolutionFailed(host.clone()))
                        as Box<dyn StdError + Send + Sync>
                })?;

            let mut safe_addrs: Vec<SocketAddr> = Vec::new();
            let mut seen = HashSet::new();
            for addr in resolved {
                let ip = addr.ip();
                if !is_allowed_mock_host && is_blocked_ip(ip) {
                    return Err(Box::new(SafetyError::SsrfBlockedIp { ip })
                        as Box<dyn StdError + Send + Sync>);
                }
                if seen.insert(ip) {
                    safe_addrs.push(addr);
                }
            }

            if safe_addrs.is_empty() {
                return Err(Box::new(SafetyError::DnsEmptyResult(host))
                    as Box<dyn StdError + Send + Sync>);
            }

            let addrs: Addrs = Box::new(safe_addrs.into_iter());
            Ok(addrs)
        })
    }
}

fn is_ssrf_error_chain(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(safety) = e.downcast_ref::<SafetyError>()
            && matches!(
                safety,
                SafetyError::SsrfBlockedIp { .. }
                    | SafetyError::BlockedHostname(_)
                    | SafetyError::IpLiteralRejected(_)
            )
        {
            return true;
        }
        current = e.source();
    }
    false
}

pub fn build_http_client(config: &OsintConfig) -> Result<reqwest::Client, reqwest::Error> {
    let budget_ms = config.per_target_timeout_ms.max(250);
    // Keep reqwest's per-request timeout strictly above observe_target's outer
    // tokio::time::timeout budget so the outer deadline owns per_target_timeout_ms
    // deterministically without a timer race.
    let client_timeout_ms = budget_ms.saturating_add(1500);
    let connect_ms = budget_ms.min(2000);
    let resolver = Arc::new(SsrfSafeDnsResolver::from_config(config));
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(resolver)
        .connect_timeout(Duration::from_millis(connect_ms))
        .timeout(Duration::from_millis(client_timeout_ms))
        .user_agent("Hackathon303-PassiveOSINT/0.1 (read-only)")
        .build()
}

pub async fn observe_target(
    client: &reqwest::Client,
    config: &OsintConfig,
    allowlist: &MockLoopbackAllowlist,
    semaphore: &Arc<Semaphore>,
    record: &FilteredRecord,
) -> OsintObservation {
    let mut obs = OsintObservation {
        seed_domain: record.record.seed_domain.clone(),
        tls: !record
            .record
            .observed_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("http://"),
        ..OsintObservation::default()
    };

    let Ok(_permit) = semaphore.acquire().await else {
        obs.errors
            .push("OSINT concurrency semaphore closed".to_string());
        return obs;
    };

    let budget = Duration::from_millis(config.per_target_timeout_ms.max(100));
    let outcome = tokio::time::timeout(
        budget,
        observe_target_inner(client, config, allowlist, record, &mut obs),
    )
    .await;

    if outcome.is_err() {
        obs.timed_out = true;
        obs.safety_flags = merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
        obs.errors
            .push(format!("Per-target OSINT timeout exceeded ({}ms)", config.per_target_timeout_ms));
    }

    // Always re-run domain health assessment on whatever partial or full signals were gathered
    let health = assess_domain_health(&DomainHealthInput {
        doh_status: obs.doh_status,
        a_records: &obs.a_records,
        aaaa_records: &obs.aaaa_records,
        ns_records: &obs.nameservers,
        rdap_not_found: obs.nxdomain && obs.doh_status != Some(3),
        http_status: obs.http_status,
        server_header: obs.server_header.as_deref(),
        body_snippet_lower: None,
    });
    if health.is_nxdomain {
        obs.nxdomain = true;
    }
    if health.is_parked {
        obs.is_parked = true;
    }
    obs.safety_flags = merge_safety_flags(&obs.safety_flags, &health.safety_flags);
    if obs.warning_status.is_none() {
        obs.warning_status = health.warning_status;
    }

    obs
}

async fn observe_target_inner(
    client: &reqwest::Client,
    config: &OsintConfig,
    allowlist: &MockLoopbackAllowlist,
    record: &FilteredRecord,
    obs: &mut OsintObservation,
) {
    let domain = record.record.seed_domain.trim();
    if domain.is_empty() {
        obs.errors.push("Missing seed_domain for OSINT".to_string());
        return;
    }

    let doh_allowlist = if allowlist.is_enabled() {
        config.build_doh_allowlist()
    } else {
        MockLoopbackAllowlist::disabled()
    };
    let rdap_allowlist = if allowlist.is_enabled() {
        config.build_rdap_allowlist()
    } else {
        MockLoopbackAllowlist::disabled()
    };
    let http_allowlist = if allowlist.is_enabled() {
        config.build_http_allowlist()
    } else {
        MockLoopbackAllowlist::disabled()
    };

    // Step A: Passive DoH (A, AAAA, NS, MX, TXT)
    if let Some(doh_base) = &config.doh_url {
        run_doh_queries(client, doh_base, domain, &doh_allowlist, obs).await;
    }

    // Validate resolved DoH IPs against SSRF private/loopback/link-local ranges
    let parsed_ips: Vec<IpAddr> = obs
        .ip_publik
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();
    if let Err(err) = validate_doh_ips(&parsed_ips) {
        obs.ssrf_blocked = true;
        obs.safety_flags =
            merge_safety_flags(&obs.safety_flags, &["ssrf_private_ip_blocked".to_string()]);
        obs.warning_status = Some("warning_ssrf_blocked".to_string());
        obs.errors.push(err.to_string());
    }

    let mut rdap_not_found = false;

    // Step B: Passive RDAP ({rdap_url}/{domain})
    if !obs.nxdomain
        && let Some(rdap_base) = &config.rdap_url
    {
        rdap_not_found = run_rdap_query(client, rdap_base, domain, &rdap_allowlist, obs).await;
        if rdap_not_found && obs.a_records.is_empty() && obs.aaaa_records.is_empty() {
            obs.nxdomain = true;
        }
    }

    // Step C: Single Passive HTTP GET with manual redirect loop (max 5 hops)
    let mut body_lower = String::new();
    if !obs.nxdomain && !obs.ssrf_blocked {
        body_lower = run_passive_http(client, config, &http_allowlist, record, obs).await;
    }

    // Step D/E: Final Parked / NXDOMAIN assessment including body & headers
    let health = assess_domain_health(&DomainHealthInput {
        doh_status: obs.doh_status,
        a_records: &obs.a_records,
        aaaa_records: &obs.aaaa_records,
        ns_records: &obs.nameservers,
        rdap_not_found,
        http_status: obs.http_status,
        server_header: obs.server_header.as_deref(),
        body_snippet_lower: if body_lower.is_empty() {
            None
        } else {
            Some(&body_lower)
        },
    });
    if health.is_nxdomain {
        obs.nxdomain = true;
    }
    if health.is_parked {
        obs.is_parked = true;
    }
    obs.safety_flags = merge_safety_flags(&obs.safety_flags, &health.safety_flags);
    if obs.warning_status.is_none() {
        obs.warning_status = health.warning_status;
    }
}

struct DohQueryError {
    message: String,
    is_timeout: bool,
}

impl DohQueryError {
    fn plain(message: String) -> Self {
        Self {
            message,
            is_timeout: false,
        }
    }
}

fn record_doh_error(obs: &mut OsintObservation, err: DohQueryError) {
    if err.is_timeout {
        obs.timed_out = true;
        obs.safety_flags =
            merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
    }
    obs.errors.push(err.message);
}

async fn query_doh_record_type(
    client: &reqwest::Client,
    doh_base: &str,
    domain: &str,
    rtype: &str,
    allowlist: &MockLoopbackAllowlist,
) -> Result<DohResponse, DohQueryError> {
    let mut url = Url::parse(doh_base)
        .map_err(|e| DohQueryError::plain(format!("Invalid DoH URL '{doh_base}': {e}")))?;
    url.query_pairs_mut()
        .append_pair("name", domain)
        .append_pair("type", rtype);

    validate_outbound_url(&url, Some(allowlist))
        .map_err(|e| DohQueryError::plain(e.to_string()))?;
    if !allowlist.is_allowed_mock_url(&url)
        && let Some(host) = url.host_str()
        && let Some(port) = url.port_or_known_default()
    {
        resolve_and_validate_host(host, port)
            .await
            .map_err(|e| DohQueryError::plain(e.to_string()))?;
    }

    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/dns-json")
        .send()
        .await
        .map_err(|e| DohQueryError {
            message: format!("DoH {rtype} request failed: {e}"),
            is_timeout: e.is_timeout(),
        })?;

    if !resp.status().is_success() {
        return Err(DohQueryError::plain(format!(
            "DoH {rtype} returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    resp.json::<DohResponse>()
        .await
        .map_err(|e| DohQueryError {
            message: format!("DoH {rtype} JSON parse error: {e}"),
            is_timeout: e.is_timeout(),
        })
}

async fn run_doh_queries(
    client: &reqwest::Client,
    doh_base: &str,
    domain: &str,
    allowlist: &MockLoopbackAllowlist,
    obs: &mut OsintObservation,
) {
    obs.doh_queried = true;
    obs.tools_used.push("doh_dns_query".to_string());

    let (a_res, aaaa_res, ns_res, mx_res, txt_res) = tokio::join!(
        query_doh_record_type(client, doh_base, domain, "A", allowlist),
        query_doh_record_type(client, doh_base, domain, "AAAA", allowlist),
        query_doh_record_type(client, doh_base, domain, "NS", allowlist),
        query_doh_record_type(client, doh_base, domain, "MX", allowlist),
        query_doh_record_type(client, doh_base, domain, "TXT", allowlist),
    );

    match a_res {
        Ok(resp) => {
            obs.doh_status = resp.status;
            if resp.status == Some(3) {
                obs.nxdomain = true;
            }
            if let Some(answers) = resp.answer {
                for ans in answers {
                    if ans.rtype == 1 {
                        let ip = ans.data.trim().to_string();
                        if !ip.is_empty() && !obs.a_records.contains(&ip) {
                            obs.a_records.push(ip);
                        }
                    }
                }
            }
        }
        Err(err) => record_doh_error(obs, err),
    }

    match aaaa_res {
        Ok(resp) => {
            if obs.doh_status.is_none() {
                obs.doh_status = resp.status;
            }
            if resp.status == Some(3) {
                obs.nxdomain = true;
            }
            if let Some(answers) = resp.answer {
                for ans in answers {
                    if ans.rtype == 28 {
                        let ip = ans.data.trim().to_string();
                        if !ip.is_empty() && !obs.aaaa_records.contains(&ip) {
                            obs.aaaa_records.push(ip);
                        }
                    }
                }
            }
        }
        Err(err) => record_doh_error(obs, err),
    }

    for ip in obs.a_records.iter().chain(obs.aaaa_records.iter()) {
        if !obs.ip_publik.contains(ip) {
            obs.ip_publik.push(ip.clone());
        }
    }

    match ns_res {
        Ok(resp) => {
            if let Some(answers) = resp.answer {
                for ans in answers {
                    if ans.rtype == 2 {
                        let ns = ans.data.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !ns.is_empty() && !obs.ns_records.contains(&ns) {
                            obs.ns_records.push(ns.clone());
                        }
                        if !ns.is_empty() && !obs.nameservers.contains(&ns) {
                            obs.nameservers.push(ns);
                        }
                    }
                }
            }
        }
        Err(err) => record_doh_error(obs, err),
    }

    match mx_res {
        Ok(resp) => {
            if let Some(answers) = resp.answer {
                for ans in answers {
                    if ans.rtype == 15 {
                        let mx = ans.data.trim().trim_end_matches('.').to_string();
                        if !mx.is_empty() && !obs.mx_records.contains(&mx) {
                            obs.mx_records.push(mx);
                        }
                    }
                }
            }
        }
        Err(err) => record_doh_error(obs, err),
    }

    match txt_res {
        Ok(resp) => {
            if let Some(answers) = resp.answer {
                for ans in answers {
                    if ans.rtype == 16 {
                        let txt = ans.data.trim().trim_matches('"').to_string();
                        if !txt.is_empty() && !obs.txt_records.contains(&txt) {
                            obs.txt_records.push(txt);
                        }
                    }
                }
            }
        }
        Err(err) => record_doh_error(obs, err),
    }
}

async fn run_rdap_query(
    client: &reqwest::Client,
    rdap_base: &str,
    domain: &str,
    allowlist: &MockLoopbackAllowlist,
    obs: &mut OsintObservation,
) -> bool {
    obs.rdap_queried = true;
    obs.tools_used.push("rdap_lookup".to_string());

    let raw_url = format!("{}/{}", rdap_base.trim_end_matches('/'), domain);
    let url = match Url::parse(&raw_url) {
        Ok(u) => u,
        Err(err) => {
            obs.errors.push(format!("Invalid RDAP URL '{raw_url}': {err}"));
            return false;
        }
    };

    if let Err(err) = validate_outbound_url(&url, Some(allowlist)) {
        obs.errors.push(err.to_string());
        return false;
    }
    if !allowlist.is_allowed_mock_url(&url)
        && let Some(host) = url.host_str()
        && let Some(port) = url.port_or_known_default()
        && let Err(err) = resolve_and_validate_host(host, port).await
    {
        obs.errors.push(err.to_string());
        return false;
    }

    let resp = match client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/rdap+json, application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            if err.is_timeout() {
                obs.timed_out = true;
                obs.safety_flags =
                    merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
            }
            obs.errors.push(format!("RDAP request failed: {err}"));
            return false;
        }
    };

    if resp.status().as_u16() == 404 {
        return true;
    }
    if !resp.status().is_success() {
        obs.errors
            .push(format!("RDAP returned HTTP {}", resp.status().as_u16()));
        return false;
    }

    let rdap: RdapResponse = match resp.json().await {
        Ok(parsed) => parsed,
        Err(err) => {
            if err.is_timeout() {
                obs.timed_out = true;
                obs.safety_flags =
                    merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
            }
            obs.errors.push(format!("RDAP JSON parse error: {err}"));
            return false;
        }
    };

    for entity in &rdap.entities {
        if entity.roles.iter().any(|r| r.eq_ignore_ascii_case("registrar"))
            && let Some(fn_name) = extract_vcard_fn(entity.vcard_array.as_ref())
            && !fn_name.is_empty()
        {
            obs.registrar = fn_name;
            break;
        }
    }

    for ev in &rdap.events {
        let action = ev.event_action.trim().to_ascii_lowercase();
        if action == "registration" && obs.whois_created_at.is_none() {
            obs.whois_created_at = ev.event_date.clone();
        } else if (action == "last changed" || action == "last update of rdap database")
            && obs.whois_updated_at.is_none()
        {
            obs.whois_updated_at = ev.event_date.clone();
        }
    }

    for ns in &rdap.nameservers {
        let name = ns.ldh_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !name.is_empty() && !obs.nameservers.contains(&name) {
            obs.nameservers.push(name);
        }
    }

    false
}

fn extract_vcard_fn(vcard_array: Option<&Value>) -> Option<String> {
    let arr = vcard_array?.as_array()?;
    let props = arr.get(1)?.as_array()?;
    for item in props {
        let fields = item.as_array()?;
        let key = fields.first()?.as_str()?;
        if key.eq_ignore_ascii_case("fn")
            && let Some(val) = fields.get(3).and_then(Value::as_str)
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn check_target_path_r4(url: &Url, mock_prefix: Option<&str>) -> bool {
    let path = url.path();
    if let Some(prefix) = mock_prefix {
        let normalized_prefix = prefix.trim_end_matches('/');
        if let Some(rest) = path.strip_prefix(normalized_prefix) {
            let trimmed = rest.trim_start_matches('/');
            // Skip the mock target domain segment `/<domain>`
            let target_subpath = match trimmed.find('/') {
                Some(idx) => &trimmed[idx..],
                None => "/",
            };
            return is_r4_safe_probe_path(target_subpath);
        }
    }
    is_r4_safe_probe_path(path)
}

async fn run_passive_http(
    client: &reqwest::Client,
    config: &OsintConfig,
    allowlist: &MockLoopbackAllowlist,
    record: &FilteredRecord,
    obs: &mut OsintObservation,
) -> String {
    obs.http_queried = true;
    obs.tools_used.push("http_passive_get".to_string());

    let mock_http_enabled = config.http_base_url.is_some();
    let mock_prefix_path = config
        .http_base_url
        .as_deref()
        .and_then(|b| Url::parse(b).ok())
        .map(|u| u.path().to_string());

    let initial_raw = if let Some(base) = &config.http_base_url {
        format!("{}/{}/", base.trim_end_matches('/'), record.record.seed_domain)
    } else {
        let scheme = if record
            .record
            .observed_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("http://")
        {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{}/", record.record.seed_domain)
    };

    let mut current_url = match Url::parse(&initial_raw) {
        Ok(u) => u,
        Err(err) => {
            obs.errors
                .push(format!("Invalid passive HTTP URL '{initial_raw}': {err}"));
            return String::new();
        }
    };

    let mut body_lower = String::new();

    for hop in 0..=config.max_redirects {
        if let Err(err) = validate_outbound_url(&current_url, Some(allowlist)) {
            obs.ssrf_blocked = true;
            obs.safety_flags =
                merge_safety_flags(&obs.safety_flags, &["ssrf_private_ip_blocked".to_string()]);
            obs.warning_status = Some("warning_ssrf_blocked".to_string());
            obs.errors.push(err.to_string());
            break;
        }

        if !check_target_path_r4(&current_url, mock_prefix_path.as_deref()) {
            obs.r4_blocked = true;
            obs.safety_flags =
                merge_safety_flags(&obs.safety_flags, &["r4_forbidden_path_blocked".to_string()]);
            obs.errors.push(format!(
                "R4 forbidden path blocked: {}",
                current_url.path()
            ));
            break;
        }

        if !allowlist.is_allowed_mock_url(&current_url)
            && let Some(host) = current_url.host_str()
            && let Some(port) = current_url.port_or_known_default()
            && let Err(err) = resolve_and_validate_host(host, port).await
        {
            obs.ssrf_blocked = true;
            obs.safety_flags =
                merge_safety_flags(&obs.safety_flags, &["ssrf_private_ip_blocked".to_string()]);
            obs.warning_status = Some("warning_ssrf_blocked".to_string());
            obs.errors.push(err.to_string());
            break;
        }

        let method = reqwest::Method::GET;
        debug_assert!(is_r4_allowed_method(&method));

        let mut resp = match client.request(method, current_url.clone()).send().await {
            Ok(r) => r,
            Err(err) => {
                if err.is_timeout() {
                    obs.timed_out = true;
                    obs.safety_flags =
                        merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
                }
                if is_ssrf_error_chain(&err) {
                    obs.ssrf_blocked = true;
                    obs.safety_flags = merge_safety_flags(
                        &obs.safety_flags,
                        &["ssrf_private_ip_blocked".to_string()],
                    );
                    obs.warning_status = Some("warning_ssrf_blocked".to_string());
                }
                obs.errors.push(format!("Passive HTTP GET failed: {err}"));
                break;
            }
        };

        let status = resp.status().as_u16();
        obs.http_status = Some(status);

        let headers_map = extract_header_map(resp.headers());
        obs.http_headers_ringkas = format_headers_summary(&headers_map);
        obs.server_header = headers_map.get("server").cloned();
        obs.x_powered_by = headers_map.get("x-powered-by").cloned();
        obs.has_hsts = headers_map.contains_key("strict-transport-security");
        obs.has_csp = headers_map.contains_key("content-security-policy");
        obs.has_xfo = headers_map.contains_key("x-frame-options");
        obs.has_xcto = headers_map.contains_key("x-content-type-options");
        obs.detected_waf = detect_waf(&headers_map, &obs.nameservers);

        if mock_http_enabled {
            if let Some(mock_tls) = headers_map.get("x-mock-tls") {
                if mock_tls.eq_ignore_ascii_case("true") {
                    obs.tls = true;
                } else if mock_tls.eq_ignore_ascii_case("false") {
                    obs.tls = false;
                }
            }
        } else {
            obs.tls = current_url.scheme() == "https";
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = headers_map.get("location")
        {
            obs.redirect_chain.push(serde_json::json!({
                "url": current_url.as_str(),
                "status": status,
                "location": loc,
            }));

            if hop >= config.max_redirects {
                obs.redirect_limit_reached = true;
                obs.safety_flags =
                    merge_safety_flags(&obs.safety_flags, &["redirect_loop".to_string()]);
                obs.errors.push(format!(
                    "Redirect loop exceeded max {} hops",
                    config.max_redirects
                ));
                break;
            }

            match current_url.join(loc) {
                Ok(next_url) => {
                    current_url = next_url;
                    continue;
                }
                Err(err) => {
                    obs.errors
                        .push(format!("Invalid redirect Location '{loc}': {err}"));
                    break;
                }
            }
        }

        // Read response body up to max_body_bytes safely via streaming chunks
        let mut body_buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let remaining = config.max_body_bytes.saturating_sub(body_buf.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    body_buf.extend_from_slice(&chunk[..take]);
                    if body_buf.len() >= config.max_body_bytes {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    if err.is_timeout() {
                        obs.timed_out = true;
                        obs.safety_flags =
                            merge_safety_flags(&obs.safety_flags, &["osint_timeout".to_string()]);
                    }
                    obs.errors.push(format!("HTTP body read warning: {err}"));
                    break;
                }
            }
        }

        if !body_buf.is_empty() {
            let body_text = String::from_utf8_lossy(&body_buf);
            body_lower = body_text.to_ascii_lowercase();
            extract_html_signals(&body_text, &body_lower, obs);
        }
        break;
    }

    body_lower
}

fn extract_header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, val) in headers.iter() {
        let key = name.as_str().to_ascii_lowercase();
        let value_str = String::from_utf8_lossy(val.as_bytes()).trim().to_string();
        map.entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&value_str);
            })
            .or_insert(value_str);
    }
    map
}

fn format_headers_summary(headers: &BTreeMap<String, String>) -> String {
    const SUMMARY_KEYS: [&str; 9] = [
        "server",
        "cf-ray",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "x-powered-by",
        "location",
        "content-type",
    ];
    let mut parts = Vec::new();
    for key in SUMMARY_KEYS {
        if let Some(val) = headers.get(key) {
            parts.push(format!("{key}: {val}"));
        }
    }
    parts.join("; ")
}

fn detect_waf(headers: &BTreeMap<String, String>, nameservers: &[String]) -> Option<String> {
    let server = headers
        .get("server")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if headers.contains_key("cf-ray")
        || server.contains("cloudflare")
        || nameservers.iter().any(|ns| ns.contains("cloudflare.com"))
    {
        return Some("cloudflare".to_string());
    }
    if headers.contains_key("x-amz-cf-id") || server.contains("cloudfront") {
        return Some("cloudfront".to_string());
    }
    if headers.contains_key("x-sucuri-id") || server.contains("sucuri") {
        return Some("sucuri".to_string());
    }
    if headers.contains_key("x-akamai-transformed") || server.contains("akamai") {
        return Some("akamai".to_string());
    }
    if headers.contains_key("x-iinfo") || server.contains("imperva") {
        return Some("imperva".to_string());
    }
    if headers
        .get("x-served-by")
        .is_some_and(|v| v.to_ascii_lowercase().contains("cache-"))
        || server.contains("fastly")
    {
        return Some("fastly".to_string());
    }
    if server.contains("ddos-guard") {
        return Some("ddos-guard".to_string());
    }
    None
}

fn extract_html_signals(body: &str, body_lower: &str, obs: &mut OsintObservation) {
    if let Some(caps) = TITLE_RE.captures(body)
        && let Some(m) = caps.get(1)
    {
        let collapsed: String = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
        if !collapsed.is_empty() {
            obs.page_title = Some(collapsed);
        }
    }

    let mut seen_kw = HashSet::new();
    for kw in PASSIVE_JUDOL_KEYWORDS {
        if body_lower.contains(kw) && seen_kw.insert(kw.to_string()) {
            obs.judol_keywords.push(kw.to_string());
        }
    }

    if let Some(m) = GA_ID_RE.find(body) {
        obs.google_analytics_id = Some(m.as_str().to_string());
    }
    if let Some(m) = GTM_ID_RE.find(body) {
        obs.google_tag_manager_id = Some(m.as_str().to_string());
    }
    if let Some(m) = ADSENSE_ID_RE.find(body) {
        obs.google_adsense_id = Some(m.as_str().to_string());
    }
    if let Some(caps) = META_PIXEL_RE.captures(body)
        && let Some(m) = caps.get(1)
    {
        obs.meta_pixel_id = Some(m.as_str().to_string());
    }
}

pub fn apply_osint_to_submission(
    record: &FilteredRecord,
    mode: CheckMode,
    obs: Option<&OsintObservation>,
    timestamp_iso: Option<&str>,
) -> MasterSubmission {
    let now_wib = timestamp_iso
        .map(ToOwned::to_owned)
        .unwrap_or_else(current_wib_timestamp);

    let mut sub = build_submission_with_timestamp(record, Some(&now_wib));

    if mode == CheckMode::OfflineCsv {
        sub.claims_json.found_at = None;
        sub.claims_json.tools_used = vec!["csv_audit_import".to_string()];
        enforce_r4_submission_invariants(&mut sub);
        return sub;
    }

    let Some(obs) = obs else {
        enforce_r4_submission_invariants(&mut sub);
        return sub;
    };

    let mut tools = Vec::new();
    if mode == CheckMode::Hybrid {
        tools.push("csv_audit_import".to_string());
    }
    for tool in &obs.tools_used {
        if !tools.contains(tool) {
            tools.push(tool.clone());
        }
    }
    sub.claims_json.tools_used = tools;

    if obs.has_live_verification() {
        sub.claims_json.found_at = Some(now_wib.clone());
    } else {
        sub.claims_json.found_at = None;
    }

    sub.dossier_data.bukti_aktif.http_status = obs.http_status;
    sub.dossier_data.bukti_aktif.http_headers_ringkas = obs.http_headers_ringkas.clone();
    sub.dossier_data.bukti_aktif.ip_publik = obs.ip_publik.clone();
    sub.dossier_data.bukti_aktif.nameservers = obs.nameservers.clone();
    sub.dossier_data.bukti_aktif.registrar = obs.registrar.clone();
    sub.dossier_data.bukti_aktif.whois_created_at = obs.whois_created_at.clone();
    sub.dossier_data.bukti_aktif.whois_updated_at = obs.whois_updated_at.clone();

    sub.dossier_data.elemen_judol.kata_kunci_promosi = obs.judol_keywords.clone();
    sub.dossier_data.klaster_operator.ns_pair = obs.nameservers.clone();

    sub.dossier_data.iklan_dan_pelacak.google_analytics_id = obs.google_analytics_id.clone();
    sub.dossier_data.iklan_dan_pelacak.google_tag_manager_id = obs.google_tag_manager_id.clone();
    sub.dossier_data.iklan_dan_pelacak.google_adsense_id = obs.google_adsense_id.clone();
    sub.dossier_data.iklan_dan_pelacak.meta_pixel_id = obs.meta_pixel_id.clone();
    sub.dossier_data.iklan_dan_pelacak.redirect_chain = obs.redirect_chain.clone();

    if obs.doh_queried || obs.nxdomain {
        let dns_label = if obs.nxdomain {
            "NXDOMAIN"
        } else if !obs.ip_publik.is_empty() {
            "ACTIVE"
        } else {
            "NO_RECORDS"
        };
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_baseline
            .dns_status = Some(dns_label.to_string());
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_baseline
            .dicatat_pada = Some(now_wib.clone());
    }

    if obs.nxdomain {
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_setelah_tindakan
            .is_down_atau_nxdomain = true;
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_setelah_tindakan
            .dns_terakhir = Some("NXDOMAIN".to_string());
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_setelah_tindakan
            .http_status_terakhir = obs.http_status;
        sub.dossier_data
            .tindakan_dan_status_down
            .status_efek_setelah_tindakan
            .dicek_pada = Some(now_wib);
    }

    if let Some(warning) = &obs.warning_status {
        sub.internal_tracking.status_internal = warning.clone();
    } else if obs.timed_out || (!obs.errors.is_empty() && !obs.has_live_verification()) {
        sub.internal_tracking.status_internal = "warning_osint_error".to_string();
    } else {
        sub.internal_tracking.status_internal = "draft_baru".to_string();
    }

    enforce_r4_submission_invariants(&mut sub);
    sub
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{IntentBucket, NormalizedRecord, RawCsvRow};

    fn sample_record(domain: &str, observed_url: &str) -> FilteredRecord {
        FilteredRecord {
            index: 1,
            intent_bucket: IntentBucket::JudolDirect,
            intent_reason: "test".to_string(),
            record: NormalizedRecord {
                raw: RawCsvRow {
                    row_number: 1,
                    link: observed_url.to_string(),
                    bentuk_catat: domain.to_string(),
                    tingkat_verifikasi: "Sedang".to_string(),
                    status_audit: "Perlu uji buka".to_string(),
                    kategori_asal: "Judi Online (Judol)".to_string(),
                    sumber_data: "test".to_string(),
                    overlap_antrean_iqbal: "tidak".to_string(),
                    alasan: "test".to_string(),
                    prioritas_tindak_lanjut: "Uji".to_string(),
                },
                seed_domain: domain.to_string(),
                observed_url: observed_url.to_string(),
                etld_plus_one: Some(domain.to_string()),
                is_valid_seed_domain: true,
                is_synthetic_tld: false,
                is_defacement_suspect: false,
                is_non_clearnet: false,
                is_ip_or_localhost: false,
                is_missing_link: false,
                safety_flags: Vec::new(),
                sibling_subdomains: Vec::new(),
                normalization_warnings: Vec::new(),
            },
        }
    }

    #[test]
    fn extracts_html_trackers_title_and_keywords() {
        let html = r#"<html><head><title>  Slot   Gacor  Resmi </title>
        <script>gtag('config', 'G-ABC123DEF9'); fbq('init', '123456789012');</script></head>
        <body><p>Slot gacor link alternatif resmi dan deposit QRIS maxwin.</p></body></html>"#;
        let mut obs = OsintObservation::default();
        extract_html_signals(html, &html.to_ascii_lowercase(), &mut obs);

        assert_eq!(obs.page_title.as_deref(), Some("Slot Gacor Resmi"));
        assert_eq!(obs.google_analytics_id.as_deref(), Some("G-ABC123DEF9"));
        assert_eq!(obs.meta_pixel_id.as_deref(), Some("123456789012"));
        assert!(obs.judol_keywords.contains(&"slot gacor".to_string()));
        assert!(obs.judol_keywords.contains(&"link alternatif".to_string()));
        assert!(obs.judol_keywords.contains(&"qris".to_string()));
    }

    #[test]
    fn offline_submission_leaves_found_at_null_and_enforces_r4() {
        let rec = sample_record("contoh303.com", "https://contoh303.com/");
        let sub = apply_osint_to_submission(
            &rec,
            CheckMode::OfflineCsv,
            None,
            Some("2026-12-04T22:00:00+07:00"),
        );
        assert_eq!(sub.claims_json.found_at, None);
        assert_eq!(sub.claims_json.tools_used, vec!["csv_audit_import"]);
        assert!(
            !sub.dossier_data
                .akses_lebih_dalam_dan_info_sensitif
                .deep_write
                .terbukti
        );
    }

    #[test]
    fn http_allowlist_is_scoped_to_http_base_url_only() {
        let cfg = OsintConfig::with_mock_endpoints(
            Some("http://127.0.0.1:45555/dns-query".to_string()),
            Some("http://127.0.0.1:45555/rdap/domain".to_string()),
            Some("http://127.0.0.1:45555/target".to_string()),
        );
        let http_allow = cfg.build_http_allowlist();
        assert!(
            validate_outbound_url(
                &Url::parse("http://127.0.0.1:45555/target/contoh.com/").unwrap(),
                Some(&http_allow)
            )
            .is_ok()
        );
        assert!(
            validate_outbound_url(
                &Url::parse("http://127.0.0.1:45555/dns-query?name=a&type=A").unwrap(),
                Some(&http_allow)
            )
            .is_err()
        );
        assert!(
            validate_outbound_url(
                &Url::parse("http://127.0.0.1:45555/rdap/domain/contoh.com").unwrap(),
                Some(&http_allow)
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn ssrf_safe_dns_resolver_blocks_loopback_unless_mock_host() {
        let non_mock = SsrfSafeDnsResolver::from_config(&OsintConfig::default());
        let name: Name = "localhost".parse().unwrap();
        let res = non_mock.resolve(name).await;
        assert!(res.is_err(), "non-mock resolver must block localhost");

        let mock_cfg = OsintConfig::with_mock_endpoints(
            None,
            None,
            Some("http://localhost:45555/target".to_string()),
        );
        let mock_resolver = SsrfSafeDnsResolver::from_config(&mock_cfg);
        let name_ok: Name = "localhost".parse().unwrap();
        let res_ok = mock_resolver.resolve(name_ok).await;
        assert!(res_ok.is_ok(), "explicit mock localhost host should resolve");
    }
}
