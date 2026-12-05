use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;

use crate::classifier::{ClassifiedRecord, TierCounts, classify_offline_csv, classify_records};
use crate::csv_ingest::{CsvIngestError, load_csv_file, parse_csv_bytes};
use crate::filter::filter_rows;
use crate::live_inspect::{
    DEFAULT_PROBE_TIMEOUT_MS, LiveInspectSummary, LiveMonitorController, LiveRecordState,
    LiveStatus, LiveStatusCounts, apply_probe_to_state, build_live_probe_client, probe_single_site,
};
use crate::models::{
    CheckMode, FilterOptions, FilteredRecord, IngestedCsv, IntentBucket, ItemCodeCatalog,
    MasterSubmission, NormalizedRecord, RawCsvRow, SecurityTier, SelectionSpec,
};
use crate::netra_ai::{
    NetraConfig, PLAYBOOK_AI_USED_LABEL, analyze_record_with_netra, ensure_playbook_ai_used,
};
use crate::normalize::{is_valid_seed_domain_str, normalize_rows};
use crate::osint::OsintConfig;
use crate::safety::enforce_r4_submission_invariants;
use crate::screenshot::{
    ScreenshotConfig, capture_url_screenshot, resolve_browser_target_url,
};
use crate::smart_finder::{
    FirecrawlConfig, detect_image_mime, extension_for_mime, find_image_for_data, find_url_for_image,
};
use crate::template::{
    ExportBundleItem, PackageLayout, build_submission_with_timestamp, bundle_base_stem,
    current_wib_timestamp, export_bundle_to_directory, export_bundle_to_zip_bytes,
    resolve_selection_bounds_clamped, validate_submission,
};
use crate::{
    ITEM_CODES_JSON, MASTER_TEMPLATE_JSON, resolve_audit_data_dir, resolve_default_csv_path,
};

pub const UI_INDEX_HTML: &str = include_str!("../assets/ui/index.html");
const MAX_UPLOAD_BYTES: usize = 15 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ManagedRecord {
    pub index: usize,
    pub classified: ClassifiedRecord,
    pub original_submission: MasterSubmission,
    pub original_tier: SecurityTier,
    pub is_edited: bool,
    pub screenshot_png: Option<Vec<u8>>,
    pub screenshot_mime: String,
    pub screenshot_error: Option<String>,
    pub live_state: LiveRecordState,
}

#[derive(Debug, Default)]
pub struct SessionState {
    pub ingested: Option<IngestedCsv>,
    pub records: Vec<ManagedRecord>,
    pub active_mode: Option<CheckMode>,
}

#[derive(Clone)]
pub struct AppState {
    pub session: Arc<RwLock<SessionState>>,
    pub osint_config: OsintConfig,
    pub firecrawl_base: Option<String>,
    pub netra_base: Option<String>,
    pub default_csv_path: PathBuf,
    pub audit_data_dir: Option<PathBuf>,
    pub item_codes: Arc<ItemCodeCatalog>,
    pub item_codes_value: Arc<Value>,
    pub template_value: Arc<Value>,
    pub live_monitor: Arc<LiveMonitorController>,
}

impl AppState {
    pub fn from_env() -> Self {
        let default_csv_path = resolve_default_csv_path();
        let audit_data_dir = resolve_audit_data_dir();

        let item_codes_value: Value =
            serde_json::from_str(ITEM_CODES_JSON).expect("embedded item-codes.json must parse");
        let item_codes: ItemCodeCatalog =
            serde_json::from_value(item_codes_value.clone()).expect("item codes catalog valid");
        let template_value: Value = serde_json::from_str(MASTER_TEMPLATE_JSON)
            .expect("embedded master-submission-template.json must parse");

        Self {
            session: Arc::new(RwLock::new(SessionState::default())),
            osint_config: OsintConfig::from_env(),
            firecrawl_base: None,
            netra_base: None,
            default_csv_path,
            audit_data_dir,
            item_codes: Arc::new(item_codes),
            item_codes_value: Arc::new(item_codes_value),
            template_value: Arc::new(template_value),
            live_monitor: Arc::new(LiveMonitorController::new()),
        }
    }

    pub fn with_osint_config(mut self, osint_config: OsintConfig) -> Self {
        self.osint_config = osint_config;
        self
    }

    pub fn with_firecrawl_base(mut self, api_base: impl Into<String>) -> Self {
        self.firecrawl_base = Some(api_base.into().trim_end_matches('/').to_string());
        self
    }

    pub fn with_netra_base(mut self, api_base: impl Into<String>) -> Self {
        self.netra_base = Some(api_base.into().trim_end_matches('/').to_string());
        self
    }

    pub fn with_default_csv_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.default_csv_path = path.into();
        self
    }
}

fn effective_firecrawl_config(state: &AppState, override_key: Option<&str>) -> FirecrawlConfig {
    let mut cfg = FirecrawlConfig::resolve(override_key);
    if let Some(base) = &state.firecrawl_base {
        cfg.api_base = base.clone();
    }
    cfg
}

fn effective_netra_config(
    state: &AppState,
    override_key: Option<&str>,
    override_model: Option<&str>,
) -> NetraConfig {
    let mut cfg = NetraConfig::resolve(override_key, override_model);
    if let Some(base) = &state.netra_base {
        cfg.api_base = base.clone();
    }
    cfg
}

#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ApiErrorBody {
            error: msg.into(),
            details: Vec::new(),
        }),
    )
        .into_response()
}

fn api_error_with_details(
    status: StatusCode,
    msg: impl Into<String>,
    details: Vec<String>,
) -> Response {
    (
        status,
        Json(ApiErrorBody {
            error: msg.into(),
            details,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
pub struct RecordSummaryDto {
    pub index: usize,
    pub seed_domain: String,
    pub security_tier: SecurityTier,
    pub intent_bucket: IntentBucket,
    pub is_edited: bool,
    pub has_screenshot: bool,
    pub screenshot_error: Option<String>,
    pub live_status: LiveStatus,
    pub live_http_status: Option<u16>,
    pub live_latency_ms: Option<u64>,
    pub went_down: bool,
    pub live_error: Option<String>,
    pub safety_flags: Vec<String>,
    pub classification_reasons: Vec<String>,
}

impl ManagedRecord {
    fn to_summary(&self) -> RecordSummaryDto {
        RecordSummaryDto {
            index: self.index,
            seed_domain: self.classified.submission.claims_json.seed_domain.clone(),
            security_tier: self.classified.security_tier,
            intent_bucket: self.classified.filtered.intent_bucket,
            is_edited: self.is_edited,
            has_screenshot: self.screenshot_png.is_some(),
            screenshot_error: self.screenshot_error.clone(),
            live_status: self.live_state.status,
            live_http_status: self.live_state.http_status,
            live_latency_ms: self.live_state.latency_ms,
            went_down: self.live_state.went_down_at.is_some(),
            live_error: self.live_state.last_error.clone(),
            safety_flags: self.classified.safety_flags.clone(),
            classification_reasons: self.classified.classification_reasons.clone(),
        }
    }
}

fn compute_tier_counts(records: &[ManagedRecord]) -> TierCounts {
    let mut counts = TierCounts::default();
    for rec in records {
        counts.increment(rec.classified.security_tier);
    }
    counts
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/health", get(health_handler))
        .route("/api/item-codes", get(item_codes_handler))
        .route("/api/csv/load-default", post(load_default_csv_handler))
        .route("/api/csv/upload", post(upload_csv_handler))
        .route("/api/run-check", post(run_check_handler))
        .route("/api/records", get(list_records_handler))
        .route(
            "/api/records/{index}/json",
            get(get_record_json_handler).put(update_record_json_handler),
        )
        .route(
            "/api/records/{index}/screenshot",
            get(get_record_screenshot_handler).post(capture_record_screenshot_handler),
        )
        .route("/api/records/{index}/reset", post(reset_record_handler))
        .route("/api/records/{index}/download", get(download_record_handler))
        .route("/api/export/zip", post(export_zip_handler))
        .route("/api/export/folder", post(export_folder_handler))
        .route("/api/smart/find-image", post(smart_find_image_handler))
        .route(
            "/api/smart/find-url-from-image",
            post(smart_find_url_from_image_handler),
        )
        .route(
            "/api/smart/enrich-missing-images",
            post(smart_enrich_missing_images_handler),
        )
        .route("/api/live-inspect/status", get(live_inspect_status_handler))
        .route("/api/live-inspect/scan-now", post(live_inspect_scan_now_handler))
        .route("/api/live-inspect/start", post(live_inspect_start_handler))
        .route("/api/live-inspect/stop", post(live_inspect_stop_handler))
        .route("/api/ai/analyze/{index}", post(ai_analyze_record_handler))
        .route("/api/ai/apply-playbook", post(ai_apply_playbook_handler))
        .route("/api/{*rest}", get(api_not_found).post(api_not_found).put(api_not_found))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(UI_INDEX_HTML)
}

async fn health_handler(State(state): State<AppState>) -> Json<Value> {
    let info = crate::health_status();
    let default_csv_exists = state.default_csv_path.exists();
    let firecrawl_configured = FirecrawlConfig::resolve(None).is_configured();
    let netra_cfg = effective_netra_config(&state, None, None);
    Json(json!({
        "name": info.name,
        "version": info.version,
        "status": info.status,
        "milestone": info.milestone,
        "default_csv_path": state.default_csv_path.display().to_string(),
        "default_csv_exists": default_csv_exists,
        "audit_data_dir": state.audit_data_dir.as_ref().map(|p| p.display().to_string()),
        "template_valid": info.template_valid,
        "item_codes_count": info.item_codes_count,
        "firecrawl_configured": firecrawl_configured,
        "netra_configured": netra_cfg.is_configured(),
        "netra_model": netra_cfg.model,
    }))
}

async fn item_codes_handler(State(state): State<AppState>) -> Json<Value> {
    Json((*state.item_codes_value).clone())
}

async fn api_not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "API route not found")
}

fn build_ingest_response(ingested: IngestedCsv) -> Value {
    let baseline = filter_rows(
        &ingested.rows,
        &FilterOptions {
            include_potential: true,
            include_synthetic: false,
            ..FilterOptions::default()
        },
    );

    let quarantined_empty = ingested
        .summary
        .quarantined_empty_link
        .max(baseline.counts.missing_link_quarantined);
    let defacement_suspect_count = baseline
        .records
        .iter()
        .filter(|r| r.record.is_defacement_suspect)
        .count();

    json!({
        "ingestion_summary": {
            "source": ingested.summary.source,
            "total_rows": ingested.summary.total_rows,
            "valid_rows": baseline.records.len(),
            "empty_link_rows": ingested.summary.empty_link_rows,
            "quarantined_empty_link": quarantined_empty,
            "duplicate_link_rows": ingested.summary.duplicate_link_rows,
            "schema_mode": ingested.summary.schema_mode,
            "detected_headers": ingested.summary.detected_headers,
            "warnings": ingested.summary.warnings,
        },
        "filter_counts": {
            "total_filtered": baseline.records.len(),
            "judol_direct": baseline.counts.judol_direct_total,
            "judol_potential": baseline.counts.judol_potential_total,
            "excluded": baseline.counts.excluded_total,
            "synthetic_excluded": baseline.counts.synthetic_excluded,
            "missing_link_quarantined": baseline.counts.missing_link_quarantined,
            "defacement_suspect_count": defacement_suspect_count,
        }
    })
}

async fn load_default_csv_handler(State(state): State<AppState>) -> Response {
    if !state.default_csv_path.exists() {
        return api_error(
            StatusCode::NOT_FOUND,
            format!(
                "Default CSV not found at {}",
                state.default_csv_path.display()
            ),
        );
    }

    match load_csv_file(&state.default_csv_path) {
        Ok(ingested) => {
            let payload = build_ingest_response(ingested.clone());
            let mut session = state.session.write().await;
            session.ingested = Some(ingested);
            session.records.clear();
            (StatusCode::OK, Json(payload)).into_response()
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct MultipartParts {
    file: Option<(String, Vec<u8>)>,
    fields: HashMap<String, String>,
}

fn extract_header_attr(header_text: &str, attr_name: &str) -> Option<String> {
    let needle = format!("{attr_name}=\"");
    let lower = header_text.to_ascii_lowercase();
    let idx = lower.find(&needle)?;
    let start = idx + needle.len();
    let rest = &header_text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_multipart_parts(body: &[u8], content_type: &str) -> Result<MultipartParts, String> {
    let lower = content_type.to_ascii_lowercase();
    let idx = lower
        .find("boundary=")
        .ok_or_else(|| "Missing multipart boundary".to_string())?;
    let after = &content_type[idx + "boundary=".len()..];
    let boundary = if let Some(rest) = after.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        after.split([';', ' ', '\t']).next().unwrap_or("")
    };
    if boundary.is_empty() {
        return Err("Empty multipart boundary".to_string());
    }

    let marker = format!("--{boundary}").into_bytes();
    let mut pos = find_bytes(body, &marker)
        .ok_or_else(|| "Multipart boundary not found in body".to_string())?
        + marker.len();

    let mut file_part: Option<(String, Vec<u8>)> = None;
    let mut first_part_fallback: Option<(String, Vec<u8>)> = None;
    let mut fields = HashMap::new();

    while pos < body.len() {
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }

        let (hdr_end_rel, sep_len) = if let Some(p) = find_bytes(&body[pos..], b"\r\n\r\n") {
            (p, 4usize)
        } else if let Some(p) = find_bytes(&body[pos..], b"\n\n") {
            (p, 2usize)
        } else {
            break;
        };

        let hdr_text = String::from_utf8_lossy(&body[pos..pos + hdr_end_rel]);
        let data_start = pos + hdr_end_rel + sep_len;
        let next_rel = find_bytes(&body[data_start..], &marker)
            .ok_or_else(|| "Unterminated multipart part".to_string())?;
        let mut data_end = data_start + next_rel;
        if data_end >= data_start + 2 && &body[data_end - 2..data_end] == b"\r\n" {
            data_end -= 2;
        } else if data_end >= data_start + 1 && body[data_end - 1] == b'\n' {
            data_end -= 1;
        }

        let part_bytes = body[data_start..data_end].to_vec();
        let hdr_lower = hdr_text.to_ascii_lowercase();
        let field_name = extract_header_attr(&hdr_text, "name").unwrap_or_default();
        let filename = extract_header_attr(&hdr_text, "filename");

        if filename.is_some()
            || hdr_lower.contains("name=\"file\"")
            || hdr_lower.contains("name=file")
            || hdr_lower.contains("name=\"image\"")
        {
            if file_part.is_none() {
                file_part = Some((
                    filename.unwrap_or_else(|| "upload.bin".to_string()),
                    part_bytes.clone(),
                ));
            }
        } else if !field_name.is_empty() {
            fields.insert(
                field_name,
                String::from_utf8_lossy(&part_bytes).trim().to_string(),
            );
        }

        if first_part_fallback.is_none() {
            first_part_fallback = Some(("upload.bin".to_string(), part_bytes));
        }

        pos = data_start + next_rel + marker.len();
    }

    Ok(MultipartParts {
        file: file_part.or(first_part_fallback),
        fields,
    })
}

fn extract_multipart_file_bytes(body: &[u8], content_type: &str) -> Result<Vec<u8>, String> {
    extract_multipart_parts(body, content_type)?
        .file
        .map(|(_, bytes)| bytes)
        .ok_or_else(|| "No file field found in multipart upload".to_string())
}

async fn upload_csv_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let csv_bytes: Vec<u8> = if ct.contains("multipart/form-data") {
        let ct_raw = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        match extract_multipart_file_bytes(&body, ct_raw) {
            Ok(bytes) => bytes,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
        }
    } else if ct.contains("application/json") {
        let parsed: Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        };
        let Some(csv_str) = parsed.get("csv").and_then(Value::as_str) else {
            return api_error(StatusCode::BAD_REQUEST, "Missing 'csv' string in JSON payload");
        };
        csv_str.as_bytes().to_vec()
    } else {
        body.to_vec()
    };

    match parse_csv_bytes(&csv_bytes, Some("upload")) {
        Ok(ingested) => {
            let payload = build_ingest_response(ingested.clone());
            let mut session = state.session.write().await;
            session.ingested = Some(ingested);
            session.records.clear();
            (StatusCode::OK, Json(payload)).into_response()
        }
        Err(CsvIngestError::Io { source, .. }) => {
            api_error(StatusCode::BAD_REQUEST, source.to_string())
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, err.to_string()),
    }
}

fn parse_check_mode(raw: &str) -> Result<CheckMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "offline_csv" => Ok(CheckMode::OfflineCsv),
        "passive_osint" => Ok(CheckMode::PassiveOsint),
        "hybrid" => Ok(CheckMode::Hybrid),
        other => Err(format!("Invalid checking mode: {other}")),
    }
}

fn parse_selection_spec(val: &Value) -> Result<SelectionSpec, String> {
    if val.is_null() {
        return Ok(SelectionSpec::All);
    }
    if let Some(s) = val.as_str() {
        if s.eq_ignore_ascii_case("all") {
            return Ok(SelectionSpec::All);
        }
        return Err(format!("Invalid selection string: {s}"));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| "selection must be 'all' or an object".to_string())?;
    if let Some(t) = obj.get("type").and_then(Value::as_str)
        && t.eq_ignore_ascii_case("all")
    {
        return Ok(SelectionSpec::All);
    }
    if let Some(count_val) = obj.get("count").or_else(|| obj.get("Count")) {
        let n = count_val
            .as_u64()
            .ok_or_else(|| "selection.count must be a positive integer".to_string())?;
        if n < 1 {
            return Err("selection.count must be >= 1".to_string());
        }
        return Ok(SelectionSpec::Count(n as usize));
    }
    if let Some(range_val) = obj.get("range").or_else(|| obj.get("Range")) {
        let range_obj = range_val
            .as_object()
            .ok_or_else(|| "selection.range must be an object {start, end}".to_string())?;
        let start = range_obj
            .get("start")
            .and_then(Value::as_u64)
            .ok_or_else(|| "selection.range.start must be an integer >= 1".to_string())?;
        let end = range_obj
            .get("end")
            .and_then(Value::as_u64)
            .ok_or_else(|| "selection.range.end must be an integer >= start".to_string())?;
        if start < 1 || end < start {
            return Err("Invalid 1-based inclusive range: require 1 <= start <= end".to_string());
        }
        return Ok(SelectionSpec::Range {
            start: start as usize,
            end: end as usize,
        });
    }
    Err("Invalid selection spec".to_string())
}

fn parse_security_tier(raw: &str) -> Result<SecurityTier, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "keamanan_ketat" => Ok(SecurityTier::KeamananKetat),
        "keamanan_sedang" => Ok(SecurityTier::KeamananSedang),
        "keamanan_lemah" => Ok(SecurityTier::KeamananLemah),
        other => Err(format!("Invalid security_tier: {other}")),
    }
}

fn effective_osint_config(state: &AppState) -> OsintConfig {
    let osint_cfg = OsintConfig::from_env();
    if state.osint_config != OsintConfig::default()
        && std::env::var("H303_OSINT_DOH_URL").is_err()
        && std::env::var("H303_OSINT_RDAP_URL").is_err()
        && std::env::var("H303_OSINT_HTTP_BASE_URL").is_err()
    {
        state.osint_config.clone()
    } else {
        osint_cfg
    }
}

fn apply_image_to_record(
    rec: &mut ManagedRecord,
    image_bytes: Vec<u8>,
    image_mime: &str,
    timestamp_wib: String,
    update_original: bool,
) {
    let stem = bundle_base_stem(rec.index, &rec.classified.submission);
    let ext = extension_for_mime(image_mime);
    let rel_path = format!("image/{stem}.{ext}");
    rec.classified
        .submission
        .dossier_data
        .bukti_aktif
        .screenshot_utama
        .file_path = Some(rel_path);
    rec.classified
        .submission
        .dossier_data
        .bukti_aktif
        .screenshot_utama
        .timestamp_wib = Some(timestamp_wib);
    if update_original {
        rec.original_submission = rec.classified.submission.clone();
    }
    rec.screenshot_png = Some(image_bytes);
    rec.screenshot_mime = image_mime.to_string();
    rec.screenshot_error = None;
}

fn apply_screenshot_to_record(
    rec: &mut ManagedRecord,
    png_bytes: Vec<u8>,
    timestamp_wib: String,
    update_original: bool,
) {
    apply_image_to_record(rec, png_bytes, "image/png", timestamp_wib, update_original);
}

async fn run_check_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        }
    };

    let Some(obj) = parsed.as_object() else {
        return api_error(StatusCode::BAD_REQUEST, "Request body must be a JSON object");
    };

    let mode_raw = obj
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("offline_csv");
    let mode = match parse_check_mode(mode_raw) {
        Ok(m) => m,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };

    let selection = match obj.get("selection") {
        Some(v) => match parse_selection_spec(v) {
            Ok(s) => s,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
        },
        None => SelectionSpec::All,
    };

    let include_synthetic = obj
        .get("include_synthetic")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let include_potential = obj
        .get("include_potential")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let direct_only = obj
        .get("direct_only")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || !include_potential;
    let capture_screenshots = obj
        .get("capture_screenshots")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let raw_rows = {
        let session = state.session.read().await;
        session
            .ingested
            .as_ref()
            .map(|i| i.rows.clone())
            .unwrap_or_default()
    };

    let filter_opts = FilterOptions {
        direct_only,
        include_potential: !direct_only,
        include_synthetic,
        include_missing_link: false,
        include_remediated_history: false,
    };

    let filtered = filter_rows(&raw_rows, &filter_opts);
    let total_filtered = filtered.records.len();

    let bounds = match resolve_selection_bounds_clamped(&selection, total_filtered) {
        Ok(b) => b,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err.to_string()),
    };

    let mut selected_filtered: Vec<_> = filtered.records[bounds].to_vec();
    for (pos, rec) in selected_filtered.iter_mut().enumerate() {
        rec.index = pos + 1;
    }

    let effective_cfg = effective_osint_config(&state);
    let batch = classify_records(&selected_filtered, mode, &effective_cfg).await;

    let mut managed = Vec::with_capacity(batch.records.len());
    for mut rec in batch.records {
        enforce_r4_submission_invariants(&mut rec.submission);
        let orig_sub = rec.submission.clone();
        let orig_tier = rec.security_tier;
        let idx = rec.index;
        managed.push(ManagedRecord {
            index: idx,
            classified: rec,
            original_submission: orig_sub,
            original_tier: orig_tier,
            is_edited: false,
            screenshot_png: None,
            screenshot_mime: "image/png".to_string(),
            screenshot_error: None,
            live_state: LiveRecordState::default(),
        });
    }

    // Auto-attach pre-existing screenshots from Audit_Semua_Data/data_jadi/image/ (or fallback subfolder)
    if let Some(audit_dir) = &state.audit_data_dir {
        let mature_root = audit_dir.join("data_jadi");
        let bulk_img_dir = mature_root.join("image");
        if mature_root.is_dir() {
            for rec in &mut managed {
                if rec.screenshot_png.is_some() {
                    continue;
                }
                let seed = rec.classified.submission.claims_json.seed_domain.trim().to_ascii_lowercase();
                if seed.is_empty() {
                    continue;
                }
                let candidates = [
                    (bulk_img_dir.join(format!("{seed}.png")), "image/png"),
                    (bulk_img_dir.join(format!("{seed}.jpg")), "image/jpeg"),
                    (bulk_img_dir.join(format!("{seed}.jpeg")), "image/jpeg"),
                    (mature_root.join(&seed).join(format!("{seed}.png")), "image/png"),
                ];
                for (path, mime) in candidates {
                    if path.is_file()
                        && let Ok(bytes) = std::fs::read(&path)
                        && bytes.len() > 8
                    {
                        let ts = current_wib_timestamp();
                        apply_screenshot_to_record(rec, bytes, ts, false);
                        rec.screenshot_mime = mime.to_string();
                        break;
                    }
                }
            }
        }
    }

    if capture_screenshots && mode != CheckMode::OfflineCsv && !managed.is_empty() {
        let ss_cfg = ScreenshotConfig::default();
        let tasks: Vec<(usize, String)> = managed
            .iter()
            .enumerate()
            .filter_map(|(pos, rec)| {
                let blocked = rec
                    .classified
                    .osint_observation
                    .as_ref()
                    .is_some_and(|o| o.nxdomain || o.ssrf_blocked || o.r4_blocked);
                if blocked {
                    return None;
                }
                let url = resolve_browser_target_url(
                    &rec.classified.submission.claims_json.seed_domain,
                    &rec.classified.submission.internal_tracking.observed_url,
                    &effective_cfg,
                );
                Some((pos, url))
            })
            .collect();

        let results: Vec<(usize, Result<crate::screenshot::ScreenshotCapture, String>)> =
            stream::iter(tasks)
                .map(|(pos, url)| {
                    let cfg = &effective_cfg;
                    let ss = &ss_cfg;
                    async move { (pos, capture_url_screenshot(&url, cfg, ss).await) }
                })
                .buffer_unordered(ss_cfg.max_concurrency)
                .collect()
                .await;

        for (pos, res) in results {
            match res {
                Ok(cap) => {
                    apply_screenshot_to_record(
                        &mut managed[pos],
                        cap.png_bytes,
                        cap.timestamp_wib,
                        true,
                    );
                }
                Err(err) => {
                    managed[pos].screenshot_error = Some(err);
                }
            }
        }
    }

    let summaries: Vec<RecordSummaryDto> = managed.iter().map(ManagedRecord::to_summary).collect();
    let tier_counts = compute_tier_counts(&managed);
    let selected_count = managed.len();
    let screenshots_captured = managed.iter().filter(|r| r.screenshot_png.is_some()).count();

    {
        let mut session = state.session.write().await;
        session.records = managed;
        session.active_mode = Some(mode);
    }

    (
        StatusCode::OK,
        Json(json!({
            "mode": mode,
            "total_filtered": total_filtered,
            "selected_count": selected_count,
            "screenshots_captured": screenshots_captured,
            "tier_counts": tier_counts,
            "records_summary": summaries,
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveStatusFilter {
    Exact(LiveStatus),
    BaruMati,
}

fn parse_live_status_filter(raw: Option<&str>) -> Result<Option<LiveStatusFilter>, String> {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        None | Some("") | Some("all") => Ok(None),
        Some("aktif") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::Aktif))),
        Some("down") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::Down))),
        Some("nxdomain") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::Nxdomain))),
        Some("diblokir") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::Diblokir))),
        Some("parked") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::Parked))),
        Some("belum_dicek") => Ok(Some(LiveStatusFilter::Exact(LiveStatus::BelumDicek))),
        Some("baru_mati") => Ok(Some(LiveStatusFilter::BaruMati)),
        Some(other) => Err(format!("Invalid live_status filter: {other}")),
    }
}

fn matches_live_filter(rec: &ManagedRecord, filter: Option<LiveStatusFilter>) -> bool {
    match filter {
        None => true,
        Some(LiveStatusFilter::Exact(st)) => rec.live_state.status == st,
        Some(LiveStatusFilter::BaruMati) => rec.live_state.went_down_at.is_some(),
    }
}

#[derive(Debug, Deserialize)]
struct ListRecordsQuery {
    tier: Option<String>,
    intent: Option<String>,
    live_status: Option<String>,
    search: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

async fn list_records_handler(
    State(state): State<AppState>,
    Query(query): Query<ListRecordsQuery>,
) -> Response {
    let tier_filter = match query.tier.as_deref().map(str::trim) {
        None | Some("") | Some("all") => None,
        Some(raw) => match parse_security_tier(raw) {
            Ok(t) => Some(t),
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
        },
    };

    let intent_filter = match query.intent.as_deref().map(str::trim) {
        None | Some("") | Some("all") => None,
        Some("judol_direct") => Some(IntentBucket::JudolDirect),
        Some("judol_potential") => Some(IntentBucket::JudolPotential),
        Some("penipuan") => Some(IntentBucket::Penipuan),
        Some("ilegal_lain") => Some(IntentBucket::IlegalLain),
        Some(other) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid intent: {other}")),
    };

    let live_filter = match parse_live_status_filter(query.live_status.as_deref()) {
        Ok(f) => f,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };

    let search = query
        .search
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 500);

    let session = state.session.read().await;
    let filtered: Vec<&ManagedRecord> = session
        .records
        .iter()
        .filter(|rec| {
            if let Some(t) = tier_filter
                && rec.classified.security_tier != t
            {
                return false;
            }
            if let Some(intent) = intent_filter
                && rec.classified.filtered.intent_bucket != intent
            {
                return false;
            }
            if !matches_live_filter(rec, live_filter) {
                return false;
            }
            if !search.is_empty()
                && !rec
                    .classified
                    .submission
                    .claims_json
                    .seed_domain
                    .to_ascii_lowercase()
                    .contains(&search)
            {
                return false;
            }
            true
        })
        .collect();

    let total = filtered.len();
    let start = page.saturating_sub(1).saturating_mul(per_page);
    let items: Vec<RecordSummaryDto> = if start >= total {
        Vec::new()
    } else {
        filtered[start..(start + per_page).min(total)]
            .iter()
            .map(|r| r.to_summary())
            .collect()
    };

    (
        StatusCode::OK,
        Json(json!({
            "items": items,
            "total": total,
            "page": page,
            "per_page": per_page,
        })),
    )
        .into_response()
}

async fn get_record_json_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> Response {
    let session = state.session.read().await;
    let Some(rec) = session.records.iter().find(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };

    let warnings = validate_submission(&rec.classified.submission, &state.item_codes);
    (
        StatusCode::OK,
        Json(json!({
            "metadata": {
                "index": rec.index,
                "seed_domain": rec.classified.submission.claims_json.seed_domain,
                "security_tier": rec.classified.security_tier,
                "intent_bucket": rec.classified.filtered.intent_bucket,
                "is_edited": rec.is_edited,
                "has_screenshot": rec.screenshot_png.is_some(),
                "screenshot_error": rec.screenshot_error,
                "safety_flags": rec.classified.safety_flags,
            },
            "submission": rec.classified.submission,
            "validation_warnings": warnings,
        })),
    )
        .into_response()
}

async fn get_record_screenshot_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> Response {
    let session = state.session.read().await;
    let Some(rec) = session.records.iter().find(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };
    let Some(png) = &rec.screenshot_png else {
        return api_error(
            StatusCode::NOT_FOUND,
            format!("No screenshot captured yet for record {index}"),
        );
    };

    let mut headers = HeaderMap::new();
    let mime = HeaderValue::from_str(&rec.screenshot_mime)
        .unwrap_or_else(|_| HeaderValue::from_static("image/png"));
    headers.insert(header::CONTENT_TYPE, mime);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::OK, headers, png.clone()).into_response()
}

async fn capture_record_screenshot_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> Response {
    let (seed_domain, observed_url, blocked_reason) = {
        let session = state.session.read().await;
        let Some(rec) = session.records.iter().find(|r| r.index == index) else {
            return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
        };
        let blocked = rec
            .classified
            .osint_observation
            .as_ref()
            .and_then(|o| {
                if o.ssrf_blocked {
                    Some("SSRF guardrail memblokir target IP privat/lokal")
                } else if o.r4_blocked {
                    Some("R4 guardrail memblokir path target")
                } else if o.nxdomain {
                    Some("Domain NXDOMAIN (tidak aktif) tidak bisa di-screenshot")
                } else {
                    None
                }
            });
        (
            rec.classified.submission.claims_json.seed_domain.clone(),
            rec.classified.submission.internal_tracking.observed_url.clone(),
            blocked.map(ToOwned::to_owned),
        )
    };

    if let Some(reason) = blocked_reason {
        return api_error(StatusCode::BAD_REQUEST, reason);
    }

    let cfg = effective_osint_config(&state);
    let ss_cfg = ScreenshotConfig::default();
    let target_url = resolve_browser_target_url(&seed_domain, &observed_url, &cfg);

    let capture = match capture_url_screenshot(&target_url, &cfg, &ss_cfg).await {
        Ok(c) => c,
        Err(err) => {
            let mut session = state.session.write().await;
            if let Some(rec) = session.records.iter_mut().find(|r| r.index == index) {
                rec.screenshot_error = Some(err.clone());
            }
            return api_error(StatusCode::BAD_GATEWAY, err);
        }
    };

    let byte_len = capture.png_bytes.len();
    let ts = capture.timestamp_wib.clone();
    let mut session = state.session.write().await;
    let Some(rec) = session.records.iter_mut().find(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };

    apply_screenshot_to_record(rec, capture.png_bytes, ts.clone(), false);
    rec.is_edited = true;
    let file_path = rec
        .classified
        .submission
        .dossier_data
        .bukti_aktif
        .screenshot_utama
        .file_path
        .clone();
    let summary = rec.to_summary();
    let submission = rec.classified.submission.clone();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "file_path": file_path,
            "timestamp_wib": ts,
            "byte_len": byte_len,
            "image_url": format!("/api/records/{index}/screenshot"),
            "record_summary": summary,
            "submission": submission,
        })),
    )
        .into_response()
}

fn check_required_template_keys(
    tpl: &Value,
    doc: &Value,
    prefix: &str,
    errors: &mut Vec<String>,
) {
    let Some(tpl_obj) = tpl.as_object() else {
        return;
    };
    let Some(doc_obj) = doc.as_object() else {
        errors.push(format!(
            "Expected JSON object at {}",
            if prefix.is_empty() { "root" } else { prefix }
        ));
        return;
    };

    for (key, tpl_val) in tpl_obj {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let Some(doc_val) = doc_obj.get(key) else {
            errors.push(format!("Missing required key: {path}"));
            continue;
        };
        if tpl_val.is_object() {
            check_required_template_keys(tpl_val, doc_val, &path, errors);
        }
    }
}

async fn update_record_json_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
    body: Bytes,
) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
    };

    let Some(body_obj) = parsed.as_object() else {
        return api_error(StatusCode::BAD_REQUEST, "Request body must be a JSON object");
    };

    let Some(sub_val) = body_obj.get("submission") else {
        return api_error(StatusCode::BAD_REQUEST, "Missing 'submission' object");
    };

    let tier_override = match body_obj.get("security_tier") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str() {
            Some(s) => match parse_security_tier(s) {
                Ok(t) => Some(t),
                Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
            },
            None => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "security_tier must be a string",
                );
            }
        },
    };

    let mut session = state.session.write().await;
    let Some(pos) = session.records.iter().position(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };

    let mut key_errors = Vec::new();
    check_required_template_keys(&state.template_value, sub_val, "", &mut key_errors);
    if !key_errors.is_empty() {
        return api_error_with_details(
            StatusCode::BAD_REQUEST,
            "Schema structure validation failed",
            key_errors,
        );
    }

    let submission: MasterSubmission = match serde_json::from_value(sub_val.clone()) {
        Ok(s) => s,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid submission field types: {err}"),
            );
        }
    };

    let mut strict_errors = Vec::new();
    if submission._schema_info.handbook_version != "1.0" {
        strict_errors.push("_schema_info.handbook_version must be \"1.0\"".to_string());
    }
    if !is_valid_seed_domain_str(submission.claims_json.seed_domain.trim()) {
        strict_errors.push(format!(
            "Invalid normalized claims_json.seed_domain: '{}'",
            submission.claims_json.seed_domain
        ));
    }
    if !state
        .item_codes
        .is_allowed_category(&submission.claims_json.category_claim)
    {
        strict_errors.push(format!(
            "Invalid claims_json.category_claim: '{}'",
            submission.claims_json.category_claim
        ));
    }
    for (idx, claim) in submission.claims_json.claims.iter().enumerate() {
        if state.item_codes.find(&claim.item_code).is_none() {
            strict_errors.push(format!(
                "Unknown item_code '{}' at claims[{idx}]",
                claim.item_code
            ));
        }
        if claim.evidence_page < 1 {
            strict_errors.push(format!(
                "Invalid evidence_page {} at claims[{idx}] (must be >= 1)",
                claim.evidence_page
            ));
        }
    }
    if submission
        .dossier_data
        .akses_lebih_dalam_dan_info_sensitif
        .deep_write
        .terbukti
    {
        strict_errors.push("R4 violation: deep_write.terbukti must remain false".to_string());
    }

    if !strict_errors.is_empty() {
        return api_error_with_details(
            StatusCode::BAD_REQUEST,
            "Schema/compliance validation failed",
            strict_errors,
        );
    }

    let warnings = validate_submission(&submission, &state.item_codes);

    {
        let rec = &mut session.records[pos];
        rec.classified.submission = submission;
        if let Some(new_tier) = tier_override {
            rec.classified.security_tier = new_tier;
        }
        rec.is_edited = true;
    }

    let tier_counts = compute_tier_counts(&session.records);
    let summary = session.records[pos].to_summary();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "validation_warnings": warnings,
            "tier_counts": tier_counts,
            "record_summary": summary,
        })),
    )
        .into_response()
}

async fn reset_record_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> Response {
    let mut session = state.session.write().await;
    let Some(pos) = session.records.iter().position(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };

    {
        let rec = &mut session.records[pos];
        rec.classified.submission = rec.original_submission.clone();
        rec.classified.security_tier = rec.original_tier;
        rec.is_edited = false;
    }

    let tier_counts = compute_tier_counts(&session.records);
    let submission = session.records[pos].classified.submission.clone();
    let summary = session.records[pos].to_summary();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "tier_counts": tier_counts,
            "submission": submission,
            "record_summary": summary,
        })),
    )
        .into_response()
}

fn sanitize_filename_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

async fn download_record_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
) -> Response {
    let session = state.session.read().await;
    let Some(rec) = session.records.iter().find(|r| r.index == index) else {
        return api_error(StatusCode::NOT_FOUND, format!("Record {index} not found"));
    };

    let sub = &rec.classified.submission;
    let json_bytes = match serde_json::to_vec_pretty(sub) {
        Ok(b) => b,
        Err(err) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON serialization error: {err}"),
            );
        }
    };

    let sub_id = if sub.claims_json.submission_id.trim().is_empty() {
        format!("rec-{index}")
    } else {
        sanitize_filename_token(&sub.claims_json.submission_id)
    };
    let domain = sanitize_filename_token(&sub.claims_json.seed_domain);
    let filename = format!("{sub_id}_{domain}.json");

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    (StatusCode::OK, headers, json_bytes).into_response()
}

fn resolve_export_layout(parsed: &Value, default_json_and_image: bool) -> (Option<SecurityTier>, bool, PackageLayout) {
    let tier_filter = match parsed.get("tier_filter").and_then(Value::as_str) {
        None | Some("") | Some("all") => None,
        Some(raw) => parse_security_tier(raw).ok(),
    };
    let split_by_tier = parsed
        .get("split_by_tier")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let layout = match parsed.get("package_layout").and_then(Value::as_str) {
        Some("panitia_bulk") => {
            if split_by_tier {
                PackageLayout::PanitiaBulkPerTier
            } else {
                PackageLayout::PanitiaBulk
            }
        }
        Some("per_link_folder") => {
            if split_by_tier {
                PackageLayout::PerLinkFolderPerTier
            } else {
                PackageLayout::PerLinkFolder
            }
        }
        _ => {
            let want_json_and_image = match parsed.get("package_layout").and_then(Value::as_str) {
                Some("json_and_image") => true,
                Some("legacy") => false,
                _ => parsed
                    .get("include_images")
                    .and_then(Value::as_bool)
                    .unwrap_or(default_json_and_image),
            };
            match (split_by_tier, want_json_and_image) {
                (false, false) => PackageLayout::JsonOnlyFlat,
                (true, false) => PackageLayout::JsonOnlyPerTier,
                (false, true) => PackageLayout::JsonAndImageFlat,
                (true, true) => PackageLayout::JsonAndImagePerTier,
            }
        }
    };
    (tier_filter, split_by_tier, layout)
}

async fn export_zip_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        }
    };

    if let Some(raw) = parsed.get("tier_filter").and_then(Value::as_str)
        && !raw.is_empty()
        && raw != "all"
        && let Err(err) = parse_security_tier(raw)
    {
        return api_error(StatusCode::BAD_REQUEST, err);
    }

    let (tier_filter, _split_by_tier, layout) = resolve_export_layout(&parsed, false);
    let live_filter = match parse_live_status_filter(
        parsed.get("live_status_filter").and_then(Value::as_str),
    ) {
        Ok(f) => f,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };

    let session = state.session.read().await;
    let mut items: Vec<ExportBundleItem<'_>> = Vec::new();
    let mut seq = 1usize;
    for rec in &session.records {
        if let Some(tf) = tier_filter
            && rec.classified.security_tier != tf
        {
            continue;
        }
        if !matches_live_filter(rec, live_filter) {
            continue;
        }
        items.push(ExportBundleItem {
            index: seq,
            submission: &rec.classified.submission,
            tier: rec.classified.security_tier,
            screenshot_png: rec.screenshot_png.as_deref(),
        });
        seq += 1;
    }

    let zip_bytes = match export_bundle_to_zip_bytes(&items, layout, None) {
        Ok(b) => b,
        Err(err) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ZIP creation failed: {err}"),
            );
        }
    };

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"hackathon-303-export.zip\""),
    );
    (StatusCode::OK, headers, zip_bytes).into_response()
}

async fn export_folder_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        }
    };

    if let Some(raw) = parsed.get("tier_filter").and_then(Value::as_str)
        && !raw.is_empty()
        && raw != "all"
        && let Err(err) = parse_security_tier(raw)
    {
        return api_error(StatusCode::BAD_REQUEST, err);
    }

    let (tier_filter, _split_by_tier, layout) = resolve_export_layout(&parsed, true);
    let live_filter = match parse_live_status_filter(
        parsed.get("live_status_filter").and_then(Value::as_str),
    ) {
        Ok(f) => f,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };

    let out_dir = match parsed.get("out_dir").and_then(Value::as_str) {
        Some(custom) if !custom.trim().is_empty() => PathBuf::from(custom.trim()),
        _ => {
            let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("hackathon-303-exports")
                .join(format!("export-{stamp}"))
        }
    };

    let session = state.session.read().await;
    let mut items: Vec<ExportBundleItem<'_>> = Vec::new();
    let mut seq = 1usize;
    for rec in &session.records {
        if let Some(tf) = tier_filter
            && rec.classified.security_tier != tf
        {
            continue;
        }
        if !matches_live_filter(rec, live_filter) {
            continue;
        }
        items.push(ExportBundleItem {
            index: seq,
            submission: &rec.classified.submission,
            tier: rec.classified.security_tier,
            screenshot_png: rec.screenshot_png.as_deref(),
        });
        seq += 1;
    }

    match export_bundle_to_directory(&items, &out_dir, layout, None) {
        Ok((written_paths, json_count, image_count)) => {
            let sample_files: Vec<String> = written_paths
                .iter()
                .take(10)
                .map(|p| p.display().to_string())
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "out_dir": out_dir.display().to_string(),
                    "json_count": json_count,
                    "image_count": image_count,
                    "file_count": written_paths.len(),
                    "sample_files": sample_files,
                })),
            )
                .into_response()
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Folder export failed: {err}"),
        ),
    }
}

fn build_discovered_managed_record(
    new_index: usize,
    seed_domain: &str,
    observed_url: &str,
    nama_situs: &str,
    source_label: &str,
    ringkasan: String,
    keywords: &[String],
    http_status: Option<u16>,
    image_bytes: Option<Vec<u8>>,
    image_mime: &str,
    timestamp_wib: Option<String>,
) -> ManagedRecord {
    let raw = RawCsvRow {
        row_number: new_index,
        link: observed_url.to_string(),
        bentuk_catat: if nama_situs.trim().is_empty() {
            seed_domain.to_string()
        } else {
            nama_situs.trim().to_string()
        },
        tingkat_verifikasi: "Sedang".to_string(),
        status_audit: "Perlu uji buka".to_string(),
        kategori_asal: "Judi Online (Judol)".to_string(),
        sumber_data: source_label.to_string(),
        overlap_antrean_iqbal: String::new(),
        alasan: ringkasan.clone(),
        prioritas_tindak_lanjut: "Pantau & lengkapi bukti".to_string(),
    };

    let norm = normalize_rows(&[raw.clone()])
        .into_iter()
        .next()
        .unwrap_or(NormalizedRecord {
            raw: raw.clone(),
            seed_domain: seed_domain.to_string(),
            observed_url: observed_url.to_string(),
            etld_plus_one: Some(seed_domain.to_string()),
            is_valid_seed_domain: true,
            is_synthetic_tld: false,
            is_defacement_suspect: false,
            is_non_clearnet: false,
            is_ip_or_localhost: false,
            is_missing_link: false,
            safety_flags: Vec::new(),
            sibling_subdomains: Vec::new(),
            normalization_warnings: Vec::new(),
        });

    let filtered = FilteredRecord {
        index: new_index,
        intent_bucket: IntentBucket::JudolDirect,
        intent_reason: format!("Smart Finder: {source_label}"),
        record: norm,
    };

    let (tier, reasons) = classify_offline_csv(&filtered);
    let now_ts = timestamp_wib.unwrap_or_else(current_wib_timestamp);
    let mut sub = build_submission_with_timestamp(&filtered, Some(&now_ts));
    sub.claims_json.found_at = Some(now_ts.clone());
    sub.claims_json.tools_used = vec!["firecrawl".to_string(), source_label.to_string()];
    sub.dossier_data.sampul.ringkasan = ringkasan;
    sub.dossier_data.bukti_aktif.http_status = http_status;
    sub.dossier_data.bukti_aktif.screenshot_utama.url_terlihat = observed_url.to_string();
    if !keywords.is_empty() {
        sub.dossier_data.elemen_judol.kata_kunci_promosi = keywords.to_vec();
    }
    enforce_r4_submission_invariants(&mut sub);

    let orig_sub = sub.clone();
    let classified = ClassifiedRecord {
        index: new_index,
        filtered,
        security_tier: tier,
        classification_reasons: reasons,
        safety_flags: Vec::new(),
        osint_observation: None,
        submission: sub,
    };

    let mut rec = ManagedRecord {
        index: new_index,
        classified,
        original_submission: orig_sub,
        original_tier: tier,
        is_edited: true,
        screenshot_png: None,
        screenshot_mime: image_mime.to_string(),
        screenshot_error: None,
        live_state: LiveRecordState::default(),
    };

    if let Some(bytes) = image_bytes {
        apply_image_to_record(&mut rec, bytes, image_mime, now_ts, true);
        rec.is_edited = true;
    }

    rec
}

async fn smart_find_image_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
    };
    let Some(obj) = parsed.as_object() else {
        return api_error(StatusCode::BAD_REQUEST, "Request body must be a JSON object");
    };

    let record_index = obj
        .get("record_index")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let api_key_override = obj.get("api_key").and_then(Value::as_str);
    let add_to_records = obj
        .get("add_to_records")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut query_or_url = obj
        .get("url")
        .or_else(|| obj.get("domain"))
        .or_else(|| obj.get("query"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut nama_situs = obj
        .get("nama_situs")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());

    if let Some(idx) = record_index {
        let session = state.session.read().await;
        let Some(rec) = session.records.iter().find(|r| r.index == idx) else {
            return api_error(StatusCode::NOT_FOUND, format!("Record {idx} not found"));
        };
        if query_or_url.is_empty() {
            let obs = rec.classified.submission.internal_tracking.observed_url.trim();
            let seed = rec.classified.submission.claims_json.seed_domain.trim();
            query_or_url = if !obs.is_empty() {
                obs.to_string()
            } else {
                seed.to_string()
            };
        }
        if nama_situs.is_none() {
            let ns = rec.classified.submission.internal_tracking.nama_situs.trim();
            if !ns.is_empty() {
                nama_situs = Some(ns.to_string());
            }
        }
    }

    if query_or_url.is_empty() && nama_situs.as_deref().unwrap_or("").is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Berikan query, domain, url, atau record_index",
        );
    }

    let fc_cfg = effective_firecrawl_config(&state, api_key_override);
    let osint_cfg = effective_osint_config(&state);

    let res = match find_image_for_data(
        &query_or_url,
        nama_situs.as_deref(),
        &fc_cfg,
        &osint_cfg,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return api_error(StatusCode::BAD_GATEWAY, err),
    };

    let byte_len = res.image_bytes.len();
    let source_stage = res.source_stage.clone();
    let resolved_url = res.resolved_url.clone();
    let seed_domain = res.seed_domain.clone();
    let ts = res.timestamp_wib.clone();

    let mut session = state.session.write().await;
    let target_index = if let Some(idx) = record_index {
        let Some(pos) = session.records.iter().position(|r| r.index == idx) else {
            return api_error(StatusCode::NOT_FOUND, format!("Record {idx} not found"));
        };
        let rec = &mut session.records[pos];
        apply_image_to_record(rec, res.image_bytes, &res.image_mime, ts.clone(), false);
        rec.is_edited = true;
        if let Some(status) = res.http_status
            && rec.classified.submission.dossier_data.bukti_aktif.http_status.is_none()
        {
            rec.classified.submission.dossier_data.bukti_aktif.http_status = Some(status);
        }
        if !res.keywords.is_empty()
            && rec
                .classified
                .submission
                .dossier_data
                .elemen_judol
                .kata_kunci_promosi
                .is_empty()
        {
            rec.classified
                .submission
                .dossier_data
                .elemen_judol
                .kata_kunci_promosi = res.keywords.clone();
        }
        idx
    } else if add_to_records {
        let new_idx = session.records.iter().map(|r| r.index).max().unwrap_or(0) + 1;
        let summary_text = format!(
            "Ditemukan via Smart Finder ({source_stage}): {} ({})",
            res.page_title.as_deref().unwrap_or(&seed_domain),
            resolved_url
        );
        let new_rec = build_discovered_managed_record(
            new_idx,
            &seed_domain,
            &resolved_url,
            nama_situs.as_deref().unwrap_or(&seed_domain),
            &source_stage,
            summary_text,
            &res.keywords,
            res.http_status,
            Some(res.image_bytes),
            &res.image_mime,
            Some(ts.clone()),
        );
        session.records.push(new_rec);
        new_idx
    } else {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "source_stage": source_stage,
                "resolved_url": resolved_url,
                "seed_domain": seed_domain,
                "timestamp_wib": ts,
                "byte_len": byte_len,
                "candidates": res.candidates,
                "pipeline_log": res.pipeline_log,
            })),
        )
            .into_response();
    };

    let tier_counts = compute_tier_counts(&session.records);
    let rec = session
        .records
        .iter()
        .find(|r| r.index == target_index)
        .expect("target record must exist");
    let summary = rec.to_summary();
    let submission = rec.classified.submission.clone();
    let file_path = submission
        .dossier_data
        .bukti_aktif
        .screenshot_utama
        .file_path
        .clone();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "index": target_index,
            "source_stage": source_stage,
            "resolved_url": resolved_url,
            "seed_domain": seed_domain,
            "file_path": file_path,
            "timestamp_wib": ts,
            "byte_len": byte_len,
            "image_url": format!("/api/records/{target_index}/screenshot"),
            "candidates": res.candidates,
            "pipeline_log": res.pipeline_log,
            "tier_counts": tier_counts,
            "record_summary": summary,
            "submission": submission,
        })),
    )
        .into_response()
}

async fn smart_find_url_from_image_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.to_ascii_lowercase().contains("multipart/form-data") {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Unggah gambar menggunakan multipart/form-data",
        );
    }

    let parts = match extract_multipart_parts(&body, ct) {
        Ok(p) => p,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };
    let Some((filename, image_bytes)) = parts.file else {
        return api_error(StatusCode::BAD_REQUEST, "Field file/image wajib diisi");
    };
    let Some(mime) = detect_image_mime(&image_bytes) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "File harus berupa gambar PNG, JPEG, atau WebP yang valid",
        );
    };

    let hint_query = parts
        .fields
        .get("hint_query")
        .or_else(|| parts.fields.get("query"))
        .map(String::as_str);
    let api_key_override = parts.fields.get("api_key").map(String::as_str);
    let add_to_records = parts
        .fields
        .get("add_to_records")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);

    let fc_cfg = effective_firecrawl_config(&state, api_key_override);
    let osint_cfg = effective_osint_config(&state);

    let analysis = match find_url_for_image(
        &image_bytes,
        mime,
        &filename,
        hint_query,
        &fc_cfg,
        &osint_cfg,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return api_error(StatusCode::BAD_GATEWAY, err),
    };

    let mut created_index = None;
    let mut created_summary = None;
    let mut created_submission = None;
    let mut tier_counts_opt = None;

    if add_to_records && let Some(best) = &analysis.best_match {
        let mut session = state.session.write().await;
        let new_idx = session.records.iter().map(|r| r.index).max().unwrap_or(0) + 1;
        let summary_text = format!(
            "Ditemukan dari gambar '{}' (OCR/Firecrawl): {} | {}",
            filename,
            analysis.enriched_title.as_deref().unwrap_or(&best.title),
            best.url
        );
        let new_rec = build_discovered_managed_record(
            new_idx,
            &best.seed_domain,
            &best.url,
            if best.title.is_empty() {
                &best.seed_domain
            } else {
                &best.title
            },
            "image_ocr_firecrawl",
            summary_text,
            &analysis.enriched_keywords,
            analysis.enriched_http_status,
            Some(image_bytes),
            mime,
            None,
        );
        session.records.push(new_rec);
        tier_counts_opt = Some(compute_tier_counts(&session.records));
        let rec = session.records.last().expect("just pushed");
        created_index = Some(rec.index);
        created_summary = Some(rec.to_summary());
        created_submission = Some(rec.classified.submission.clone());
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "filename": filename,
            "image_mime": mime,
            "index": created_index,
            "image_url": created_index.map(|idx| format!("/api/records/{idx}/screenshot")),
            "analysis": analysis,
            "tier_counts": tier_counts_opt,
            "record_summary": created_summary,
            "submission": created_submission,
        })),
    )
        .into_response()
}

async fn smart_enrich_missing_images_handler(
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        }
    };

    let limit = parsed
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 25) as usize;
    let tier_filter = match parsed.get("tier_filter").and_then(Value::as_str) {
        None | Some("") | Some("all") => None,
        Some(raw) => match parse_security_tier(raw) {
            Ok(t) => Some(t),
            Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
        },
    };
    let api_key_override = parsed.get("api_key").and_then(Value::as_str);
    let fc_cfg = effective_firecrawl_config(&state, api_key_override);
    let osint_cfg = effective_osint_config(&state);

    let targets: Vec<(usize, String, String)> = {
        let session = state.session.read().await;
        session
            .records
            .iter()
            .filter(|rec| {
                if rec.screenshot_png.is_some() {
                    return false;
                }
                if let Some(tf) = tier_filter
                    && rec.classified.security_tier != tf
                {
                    return false;
                }
                !rec.classified
                    .osint_observation
                    .as_ref()
                    .is_some_and(|o| o.nxdomain || o.ssrf_blocked || o.r4_blocked)
            })
            .take(limit)
            .map(|rec| {
                let obs = rec.classified.submission.internal_tracking.observed_url.trim();
                let seed = rec.classified.submission.claims_json.seed_domain.trim();
                let target = if !obs.is_empty() {
                    obs.to_string()
                } else {
                    seed.to_string()
                };
                let name = rec.classified.submission.internal_tracking.nama_situs.clone();
                (rec.index, target, name)
            })
            .collect()
    };

    if targets.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "attempted": 0,
                "succeeded": 0,
                "failed": 0,
                "results": [],
            })),
        )
            .into_response();
    }

    let outcomes = stream::iter(targets)
        .map(|(idx, target, name)| {
            let fc = &fc_cfg;
            let osint = &osint_cfg;
            async move {
                let res = find_image_for_data(&target, Some(&name), fc, osint).await;
                (idx, res)
            }
        })
        .buffer_unordered(3)
        .collect::<Vec<_>>()
        .await;

    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut details = Vec::new();
    let mut session = state.session.write().await;

    for (idx, res) in outcomes {
        match res {
            Ok(img) => {
                if let Some(rec) = session.records.iter_mut().find(|r| r.index == idx) {
                    apply_image_to_record(
                        rec,
                        img.image_bytes,
                        &img.image_mime,
                        img.timestamp_wib.clone(),
                        false,
                    );
                    rec.is_edited = true;
                }
                succeeded += 1;
                details.push(json!({
                    "index": idx,
                    "ok": true,
                    "source_stage": img.source_stage,
                    "resolved_url": img.resolved_url,
                }));
            }
            Err(err) => {
                if let Some(rec) = session.records.iter_mut().find(|r| r.index == idx) {
                    rec.screenshot_error = Some(err.clone());
                }
                failed += 1;
                details.push(json!({
                    "index": idx,
                    "ok": false,
                    "error": err,
                }));
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "attempted": succeeded + failed,
            "succeeded": succeeded,
            "failed": failed,
            "results": details,
        })),
    )
        .into_response()
}

fn compute_live_counts(records: &[ManagedRecord]) -> LiveStatusCounts {
    let mut counts = LiveStatusCounts::default();
    for rec in records {
        match rec.live_state.status {
            LiveStatus::Aktif => counts.aktif += 1,
            LiveStatus::Down => counts.down += 1,
            LiveStatus::Nxdomain => counts.nxdomain += 1,
            LiveStatus::Diblokir => counts.diblokir += 1,
            LiveStatus::Parked => counts.parked += 1,
            LiveStatus::BelumDicek => counts.belum_dicek += 1,
        }
        if rec.live_state.went_down_at.is_some() {
            counts.baru_mati += 1;
        }
    }
    counts
}

async fn run_live_inspect_sweep(
    state: &AppState,
    concurrency: usize,
) -> Result<LiveInspectSummary, String> {
    let conc = concurrency.clamp(1, 128);
    let osint_cfg = effective_osint_config(state);
    let client = build_live_probe_client(DEFAULT_PROBE_TIMEOUT_MS)?;

    let targets: Vec<(usize, String, String)> = {
        let session = state.session.read().await;
        session
            .records
            .iter()
            .map(|r| {
                (
                    r.index,
                    r.classified.submission.claims_json.seed_domain.clone(),
                    r.classified.submission.internal_tracking.observed_url.clone(),
                )
            })
            .collect()
    };

    let total_targets = targets.len();
    {
        let mut sum = state.live_monitor.summary.write().await;
        sum.in_progress = true;
        sum.total_in_sweep = total_targets;
        sum.checked_in_sweep = 0;
        sum.running = state.live_monitor.running.load(Ordering::Relaxed);
        sum.interval_sec = state.live_monitor.interval_sec.load(Ordering::Relaxed);
        sum.concurrency = conc;
    }

    let started = Instant::now();
    let outcomes = stream::iter(targets)
        .map(|(idx, seed, obs_url)| {
            let client_ref = &client;
            let cfg_ref = &osint_cfg;
            async move {
                let outcome = probe_single_site(client_ref, &seed, &obs_url, cfg_ref).await;
                (idx, outcome)
            }
        })
        .buffer_unordered(conc)
        .collect::<Vec<_>>()
        .await;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let checked_count = outcomes.len();

    let counts = {
        let mut session = state.session.write().await;
        let mut idx_map: HashMap<usize, usize> = HashMap::with_capacity(session.records.len());
        for (pos, rec) in session.records.iter().enumerate() {
            idx_map.insert(rec.index, pos);
        }
        for (idx, outcome) in &outcomes {
            if let Some(&pos) = idx_map.get(idx) {
                let rec = &mut session.records[pos];
                apply_probe_to_state(
                    &mut rec.live_state,
                    outcome,
                    &mut rec.classified.submission,
                );
            }
        }
        compute_live_counts(&session.records)
    };

    let mut sum = state.live_monitor.summary.write().await;
    sum.in_progress = false;
    sum.sweep_count += 1;
    sum.last_sweep_at = Some(current_wib_timestamp());
    sum.last_sweep_duration_ms = elapsed_ms;
    sum.checked_in_sweep = checked_count;
    sum.total_in_sweep = total_targets;
    sum.running = state.live_monitor.running.load(Ordering::Relaxed);
    sum.interval_sec = state.live_monitor.interval_sec.load(Ordering::Relaxed);
    sum.concurrency = conc;
    sum.counts = counts;

    Ok(sum.clone())
}

async fn live_inspect_status_handler(State(state): State<AppState>) -> Json<LiveInspectSummary> {
    let counts = {
        let session = state.session.read().await;
        compute_live_counts(&session.records)
    };
    let mut sum = state.live_monitor.summary.write().await;
    sum.running = state.live_monitor.running.load(Ordering::Relaxed);
    sum.interval_sec = state.live_monitor.interval_sec.load(Ordering::Relaxed);
    sum.concurrency = state.live_monitor.concurrency.load(Ordering::Relaxed);
    sum.counts = counts;
    Json(sum.clone())
}

async fn live_inspect_scan_now_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or(json!({}))
    };
    let conc = parsed
        .get("concurrency")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, 128))
        .unwrap_or_else(|| state.live_monitor.concurrency.load(Ordering::Relaxed));

    match run_live_inspect_sweep(&state, conc).await {
        Ok(sum) => (StatusCode::OK, Json(sum)).into_response(),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn live_inspect_start_handler(State(state): State<AppState>, body: Bytes) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or(json!({}))
    };

    let interval_sec = parsed
        .get("interval_sec")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 300);
    let concurrency = parsed
        .get("concurrency")
        .and_then(Value::as_u64)
        .map(|v| (v as usize).clamp(1, 128))
        .unwrap_or(32);

    state
        .live_monitor
        .interval_sec
        .store(interval_sec, Ordering::Relaxed);
    state
        .live_monitor
        .concurrency
        .store(concurrency, Ordering::Relaxed);
    state.live_monitor.running.store(true, Ordering::Relaxed);
    state.live_monitor.notify.notify_waiters();

    if state
        .live_monitor
        .loop_spawned
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let bg_state = state.clone();
        tokio::spawn(async move {
            loop {
                if !bg_state.live_monitor.running.load(Ordering::Relaxed) {
                    break;
                }
                let conc = bg_state.live_monitor.concurrency.load(Ordering::Relaxed);
                let _ = run_live_inspect_sweep(&bg_state, conc).await;
                if !bg_state.live_monitor.running.load(Ordering::Relaxed) {
                    break;
                }
                let wait_secs = bg_state
                    .live_monitor
                    .interval_sec
                    .load(Ordering::Relaxed)
                    .clamp(1, 300);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                    _ = bg_state.live_monitor.notify.notified() => {}
                }
            }
            bg_state
                .live_monitor
                .loop_spawned
                .store(false, Ordering::Release);
            let mut sum = bg_state.live_monitor.summary.write().await;
            sum.running = false;
            sum.in_progress = false;
        });
    }

    let counts = {
        let session = state.session.read().await;
        compute_live_counts(&session.records)
    };
    let mut sum = state.live_monitor.summary.write().await;
    sum.running = true;
    sum.interval_sec = interval_sec;
    sum.concurrency = concurrency;
    sum.counts = counts;
    (StatusCode::OK, Json(sum.clone())).into_response()
}

async fn live_inspect_stop_handler(State(state): State<AppState>) -> Json<LiveInspectSummary> {
    state.live_monitor.running.store(false, Ordering::Relaxed);
    state.live_monitor.notify.notify_waiters();

    let mut sum = state.live_monitor.summary.write().await;
    sum.running = false;
    Json(sum.clone())
}

async fn ai_analyze_record_handler(
    State(state): State<AppState>,
    Path(index): Path<usize>,
    body: Bytes,
) -> Response {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, format!("Invalid JSON: {err}")),
        }
    };

    let override_key = parsed.get("netra_api_key").and_then(Value::as_str);
    let override_model = parsed.get("model").and_then(Value::as_str);
    let allow_queue_fallback = parsed
        .get("allow_queue_fallback")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let cfg = effective_netra_config(&state, override_key, override_model);

    let snapshot = {
        let session = state.session.read().await;
        session
            .records
            .iter()
            .find(|r| r.index == index)
            .map(|r| r.classified.submission.clone())
    };
    let Some(sub) = snapshot else {
        return api_error(
            StatusCode::NOT_FOUND,
            format!("Record {index} not found in current session"),
        );
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("HTTP client error: {err}"),
            );
        }
    };

    match analyze_record_with_netra(&client, &cfg, &sub).await {
        Ok(res) => {
            let mut session = state.session.write().await;
            let Some(rec) = session.records.iter_mut().find(|r| r.index == index) else {
                return api_error(StatusCode::NOT_FOUND, format!("Record {index} disappeared"));
            };
            let s = &mut rec.classified.submission;
            if !res.ringkasan.trim().is_empty() {
                s.dossier_data.sampul.ringkasan = res.ringkasan.clone();
            }
            if !res.suggested_category.trim().is_empty() {
                s.claims_json.category_claim = res.suggested_category.clone();
            }
            for kw in &res.keywords {
                if !s
                    .dossier_data
                    .elemen_judol
                    .kata_kunci_promosi
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(kw))
                {
                    s.dossier_data.elemen_judol.kata_kunci_promosi.push(kw.clone());
                }
            }
            ensure_playbook_ai_used(s);
            let ts = current_wib_timestamp();
            s.internal_tracking.updated_at = Some(ts);
            rec.is_edited = true;

            (
                StatusCode::OK,
                Json(json!({
                    "index": index,
                    "netra_live": true,
                    "model_used": res.model_used,
                    "ringkasan": s.dossier_data.sampul.ringkasan,
                    "ai_used": s.claims_json.ai_used,
                    "record": rec.to_summary(),
                })),
            )
                .into_response()
        }
        Err(err) => {
            if allow_queue_fallback {
                let mut session = state.session.write().await;
                if let Some(rec) = session.records.iter_mut().find(|r| r.index == index) {
                    ensure_playbook_ai_used(&mut rec.classified.submission);
                    let summary = rec.to_summary();
                    let ai_used = rec.classified.submission.claims_json.ai_used.clone();
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "index": index,
                            "netra_live": false,
                            "fallback_used": true,
                            "warning": err,
                            "ai_used": ai_used,
                            "record": summary,
                        })),
                    )
                        .into_response();
                }
            }
            api_error(StatusCode::BAD_GATEWAY, err)
        }
    }
}

async fn ai_apply_playbook_handler(State(state): State<AppState>) -> Json<Value> {
    let mut updated = 0usize;
    let total;
    {
        let mut session = state.session.write().await;
        total = session.records.len();
        for rec in &mut session.records {
            if ensure_playbook_ai_used(&mut rec.classified.submission) {
                updated += 1;
                rec.is_edited = true;
            }
        }
    }
    Json(json!({
        "total_records": total,
        "updated_records": updated,
        "ai_used_label": PLAYBOOK_AI_USED_LABEL,
    }))
}
