use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::time::{Duration, Instant};

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock};
use url::Url;

use crate::models::MasterSubmission;
use crate::osint::OsintConfig;
use crate::safety::{
    SafetyError, is_r4_safe_probe_path, resolve_and_validate_host, validate_outbound_url,
};
use crate::template::current_wib_timestamp;

pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_800;
pub const DEFAULT_LIVE_INTERVAL_SEC: u64 = 5;
pub const DEFAULT_LIVE_CONCURRENCY: usize = 32;
const MAX_BODY_SNIPPET_BYTES: usize = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LiveStatus {
    #[default]
    BelumDicek,
    Aktif,
    Down,
    Nxdomain,
    Diblokir,
    Parked,
}

impl LiveStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BelumDicek => "belum_dicek",
            Self::Aktif => "aktif",
            Self::Down => "down",
            Self::Nxdomain => "nxdomain",
            Self::Diblokir => "diblokir",
            Self::Parked => "parked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LiveRecordState {
    pub status: LiveStatus,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub last_checked_at: Option<String>,
    pub was_active_before: bool,
    pub went_down_at: Option<String>,
    pub consecutive_failures: u32,
    pub total_checks: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LiveStatusCounts {
    pub aktif: usize,
    pub down: usize,
    pub nxdomain: usize,
    pub diblokir: usize,
    pub parked: usize,
    pub belum_dicek: usize,
    pub baru_mati: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveInspectSummary {
    pub running: bool,
    pub interval_sec: u64,
    pub concurrency: usize,
    pub in_progress: bool,
    pub sweep_count: u64,
    pub last_sweep_at: Option<String>,
    pub last_sweep_duration_ms: u64,
    pub checked_in_sweep: usize,
    pub total_in_sweep: usize,
    pub counts: LiveStatusCounts,
}

impl Default for LiveInspectSummary {
    fn default() -> Self {
        Self {
            running: false,
            interval_sec: DEFAULT_LIVE_INTERVAL_SEC,
            concurrency: DEFAULT_LIVE_CONCURRENCY,
            in_progress: false,
            sweep_count: 0,
            last_sweep_at: None,
            last_sweep_duration_ms: 0,
            checked_in_sweep: 0,
            total_in_sweep: 0,
            counts: LiveStatusCounts::default(),
        }
    }
}

pub struct LiveMonitorController {
    pub running: AtomicBool,
    pub loop_spawned: AtomicBool,
    pub interval_sec: AtomicU64,
    pub concurrency: AtomicUsize,
    pub notify: Notify,
    pub summary: RwLock<LiveInspectSummary>,
}

impl Default for LiveMonitorController {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveMonitorController {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            loop_spawned: AtomicBool::new(false),
            interval_sec: AtomicU64::new(DEFAULT_LIVE_INTERVAL_SEC),
            concurrency: AtomicUsize::new(DEFAULT_LIVE_CONCURRENCY),
            notify: Notify::new(),
            summary: RwLock::new(LiveInspectSummary::default()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub status: LiveStatus,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub checked_at: String,
    pub error: Option<String>,
}

pub fn build_live_probe_client(timeout_ms: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .connect_timeout(Duration::from_millis(timeout_ms.min(2_200)))
        .pool_max_idle_per_host(16)
        .danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .user_agent("Hackathon303-LiveInspect/1.0 (Read-Only Availability Monitor)")
        .build()
        .map_err(|e| format!("Gagal membuat Live Inspect HTTP client: {e}"))
}

fn resolve_probe_target_url(seed_domain: &str, observed_url: &str, osint_cfg: &OsintConfig) -> String {
    if let Some(base) = &osint_cfg.http_base_url {
        let trimmed = base.trim_end_matches('/');
        if !trimmed.is_empty() {
            return format!("{trimmed}/{seed_domain}/");
        }
    }
    let trimmed = observed_url.trim();
    if trimmed.to_ascii_lowercase().starts_with("http://")
        || trimmed.to_ascii_lowercase().starts_with("https://")
    {
        trimmed.to_string()
    } else {
        format!("https://{seed_domain}/")
    }
}

fn is_blockpage_indicator(text_lower: &str) -> bool {
    const INDICATORS: [&str; 6] = [
        "trustpositif",
        "internetpositif",
        "aduankonten",
        "internet sehat",
        "situs ini diblokir",
        "kominfo.go.id/block",
    ];
    INDICATORS.iter().any(|k| text_lower.contains(k))
}

fn is_parked_indicator(text_lower: &str) -> bool {
    const INDICATORS: [&str; 4] = [
        "domain is for sale",
        "this domain is for sale",
        "buy this domain",
        "domain ini tersedia untuk dijual",
    ];
    INDICATORS.iter().any(|k| text_lower.contains(k))
}

pub async fn probe_single_site(
    client: &reqwest::Client,
    seed_domain: &str,
    observed_url: &str,
    osint_cfg: &OsintConfig,
) -> ProbeOutcome {
    let started = Instant::now();
    let checked_at = current_wib_timestamp();
    let initial_url = resolve_probe_target_url(seed_domain, observed_url, osint_cfg);

    let Ok(mut current_url) = Url::parse(&initial_url) else {
        return ProbeOutcome {
            status: LiveStatus::Down,
            http_status: None,
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at,
            error: Some(format!("Invalid target URL: {initial_url}")),
        };
    };

    let allowlist = osint_cfg.build_http_allowlist();
    let mut hops = 0usize;

    loop {
        if let Err(err) = validate_outbound_url(&current_url, Some(&allowlist)) {
            return ProbeOutcome {
                status: LiveStatus::Diblokir,
                http_status: None,
                latency_ms: started.elapsed().as_millis() as u64,
                checked_at,
                error: Some(err.to_string()),
            };
        }
        if !is_r4_safe_probe_path(current_url.path()) {
            return ProbeOutcome {
                status: LiveStatus::Diblokir,
                http_status: None,
                latency_ms: started.elapsed().as_millis() as u64,
                checked_at,
                error: Some("Blocked sensitive R4 path".to_string()),
            };
        }

        if !allowlist.is_allowed_mock_url(&current_url)
            && let Some(host) = current_url.host_str()
            && let Some(port) = current_url.port_or_known_default()
            && let Err(err) = resolve_and_validate_host(host, port).await
        {
            let status = match err {
                SafetyError::DnsResolutionFailed { .. } => LiveStatus::Nxdomain,
                _ => LiveStatus::Diblokir,
            };
            return ProbeOutcome {
                status,
                http_status: None,
                latency_ms: started.elapsed().as_millis() as u64,
                checked_at,
                error: Some(err.to_string()),
            };
        }

        let resp = match client.get(current_url.clone()).send().await {
            Ok(r) => r,
            Err(err) => {
                // If HTTPS failed on connection/TLS before receiving response and initial URL was auto-upgraded
                // without explicit scheme or retry needed, try plain HTTP once.
                if hops == 0
                    && current_url.scheme() == "https"
                    && !observed_url.trim().to_ascii_lowercase().starts_with("https://")
                    && !allowlist.is_allowed_mock_url(&current_url)
                    && let Ok(http_fallback) = Url::parse(&format!("http://{seed_domain}/"))
                    && let Ok(r2) = client.get(http_fallback.clone()).send().await
                {
                    current_url = http_fallback;
                    r2
                } else {
                    let msg = err.to_string();
                    let lower = msg.to_ascii_lowercase();
                    let status = if lower.contains("dns") || lower.contains("no such host") || lower.contains("failed to lookup") {
                        LiveStatus::Nxdomain
                    } else {
                        LiveStatus::Down
                    };
                    return ProbeOutcome {
                        status,
                        http_status: None,
                        latency_ms: started.elapsed().as_millis() as u64,
                        checked_at,
                        error: Some(msg.chars().take(180).collect()),
                    };
                }
            }
        };

        let code = resp.status().as_u16();
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc_val) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                let loc_lower = loc_val.to_ascii_lowercase();
                if is_blockpage_indicator(&loc_lower) {
                    return ProbeOutcome {
                        status: LiveStatus::Diblokir,
                        http_status: Some(code),
                        latency_ms: started.elapsed().as_millis() as u64,
                        checked_at,
                        error: Some(format!("Redirected to blockpage: {loc_val}")),
                    };
                }
                if hops < 3
                    && let Ok(next_url) = current_url.join(loc_val)
                {
                    current_url = next_url;
                    hops += 1;
                    continue;
                }
            }
        }

        let mut snippet_bytes = Vec::new();
        let mut stream_resp = resp;
        while let Ok(Some(chunk)) = stream_resp.chunk().await {
            let remaining = MAX_BODY_SNIPPET_BYTES.saturating_sub(snippet_bytes.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            snippet_bytes.extend_from_slice(&chunk[..take]);
            if snippet_bytes.len() >= MAX_BODY_SNIPPET_BYTES {
                break;
            }
        }
        let body_lower = String::from_utf8_lossy(&snippet_bytes).to_ascii_lowercase();
        let latency_ms = started.elapsed().as_millis() as u64;

        let (status, error) = if is_blockpage_indicator(&body_lower) {
            (
                LiveStatus::Diblokir,
                Some("Blockpage ISP / TrustPositif terdeteksi".to_string()),
            )
        } else if is_parked_indicator(&body_lower) {
            (
                LiveStatus::Parked,
                Some("Halaman domain parked / for sale".to_string()),
            )
        } else if code >= 500 || code == 404 || code == 410 {
            (
                LiveStatus::Down,
                Some(format!("HTTP {code}")),
            )
        } else {
            (LiveStatus::Aktif, None)
        };

        return ProbeOutcome {
            status,
            http_status: Some(code),
            latency_ms,
            checked_at,
            error,
        };
    }
}

pub fn apply_probe_to_state(
    state: &mut LiveRecordState,
    outcome: &ProbeOutcome,
    submission: &mut MasterSubmission,
) {
    state.total_checks += 1;
    state.http_status = outcome.http_status;
    state.latency_ms = Some(outcome.latency_ms);
    state.last_checked_at = Some(outcome.checked_at.clone());
    state.last_error = outcome.error.clone();
    state.status = outcome.status;

    match outcome.status {
        LiveStatus::Aktif => {
            state.was_active_before = true;
            state.consecutive_failures = 0;
            state.went_down_at = None;
        }
        LiveStatus::Down | LiveStatus::Nxdomain => {
            state.consecutive_failures += 1;
            if state.was_active_before && state.went_down_at.is_none() {
                state.went_down_at = Some(outcome.checked_at.clone());
            }
        }
        LiveStatus::Diblokir | LiveStatus::Parked | LiveStatus::BelumDicek => {
            state.consecutive_failures = 0;
        }
    }

    let efek = &mut submission
        .dossier_data
        .tindakan_dan_status_down
        .status_efek_setelah_tindakan;
    efek.http_status_terakhir = outcome.http_status;
    efek.dicek_pada = Some(outcome.checked_at.clone());
    efek.is_down_atau_nxdomain = matches!(outcome.status, LiveStatus::Down | LiveStatus::Nxdomain);
    efek.diblokir_jejaring_id = outcome.status == LiveStatus::Diblokir;
    efek.dns_terakhir = Some(match outcome.status {
        LiveStatus::Nxdomain => "NXDOMAIN".to_string(),
        LiveStatus::Aktif => "ACTIVE".to_string(),
        LiveStatus::Diblokir => "BLOCKED_ID".to_string(),
        LiveStatus::Parked => "PARKED".to_string(),
        LiveStatus::Down => "DOWN_UNREACHABLE".to_string(),
        LiveStatus::BelumDicek => "UNKNOWN".to_string(),
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use super::*;
    use axum::{Router, response::Html, routing::get};

    #[tokio::test]
    async fn live_inspect_classifies_statuses_and_tracks_aktif_to_down_transition() {
        let toggle = Arc::new(AtomicBool::new(true));
        let toggle_srv = Arc::clone(&toggle);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Router::new()
            .route(
                "/target/active.test/",
                get(move || {
                    let is_up = toggle_srv.load(std::sync::atomic::Ordering::Relaxed);
                    async move {
                        if is_up {
                            (axum::http::StatusCode::OK, Html("<html><body>Slot Aktif</body></html>"))
                        } else {
                            (axum::http::StatusCode::SERVICE_UNAVAILABLE, Html("<html><body>503 Down</body></html>"))
                        }
                    }
                }),
            )
            .route(
                "/target/blocked.test/",
                get(|| async {
                    (
                        axum::http::StatusCode::OK,
                        Html("<html><body>Diblokir oleh TrustPositif Kominfo</body></html>"),
                    )
                }),
            )
            .route(
                "/target/parked.test/",
                get(|| async {
                    (
                        axum::http::StatusCode::OK,
                        Html("<html><body>This domain is for sale</body></html>"),
                    )
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = OsintConfig::with_mock_endpoints(None, None, Some(format!("http://{addr}/target")));
        let client = build_live_probe_client(2_500).unwrap();

        // Sweep 1: active.test -> Aktif
        let p1 = probe_single_site(&client, "active.test", "https://active.test/", &cfg).await;
        assert_eq!(p1.status, LiveStatus::Aktif);
        assert_eq!(p1.http_status, Some(200));

        let mut st = LiveRecordState::default();
        let mut sub = MasterSubmission::default();
        apply_probe_to_state(&mut st, &p1, &mut sub);
        assert!(st.was_active_before);
        assert!(st.went_down_at.is_none());
        assert!(!sub.dossier_data.tindakan_dan_status_down.status_efek_setelah_tindakan.is_down_atau_nxdomain);

        // Toggle active.test -> 503 Down
        toggle.store(false, std::sync::atomic::Ordering::Relaxed);
        let p2 = probe_single_site(&client, "active.test", "https://active.test/", &cfg).await;
        assert_eq!(p2.status, LiveStatus::Down);
        assert_eq!(p2.http_status, Some(503));

        apply_probe_to_state(&mut st, &p2, &mut sub);
        assert!(st.was_active_before);
        assert!(st.went_down_at.is_some());
        assert_eq!(st.consecutive_failures, 1);
        assert!(sub.dossier_data.tindakan_dan_status_down.status_efek_setelah_tindakan.is_down_atau_nxdomain);

        // Blocked & Parked
        let pb = probe_single_site(&client, "blocked.test", "https://blocked.test/", &cfg).await;
        assert_eq!(pb.status, LiveStatus::Diblokir);
        let pp = probe_single_site(&client, "parked.test", "https://parked.test/", &cfg).await;
        assert_eq!(pp.status, LiveStatus::Parked);
    }
}
