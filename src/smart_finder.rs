use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use regex::Regex;
use reqwest::header;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::normalize::normalize_seed_domain;
use crate::osint::{OsintConfig, build_http_client};
use crate::safety::{
    MockLoopbackAllowlist, is_r4_safe_probe_path, resolve_and_validate_host, validate_outbound_url,
};
use crate::screenshot::{ScreenshotConfig, capture_url_screenshot, resolve_browser_target_url};
use crate::template::current_wib_timestamp;

pub const DEFAULT_FIRECRAWL_BASE: &str = "https://api.firecrawl.dev";
static OCR_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bhttps?://[a-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}"#)
        .expect("URL regex must compile")
});

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|id|co\.id|ac\.id|go\.id|sch\.id|xyz|cfd|vip|bet|win|club|online|site|live|top|click|pro|fun|io|me|tv|cc|info|biz)\b")
        .expect("domain regex must compile")
});

static OG_IMAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta[^>]+(?:property|name)\s*=\s*["'](?:og:image|twitter:image)["'][^>]*content\s*=\s*["']([^"']+)["']|<meta[^>]+content\s*=\s*["']([^"']+)["'][^>]*(?:property|name)\s*=\s*["'](?:og:image|twitter:image)["']"#)
        .expect("og:image regex must compile")
});

static HTML_TITLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex must compile")
});

const JUDOL_SIGNAL_WORDS: [&str; 18] = [
    "slot gacor",
    "maxwin",
    "toto macau",
    "togel",
    "judol",
    "judi online",
    "rtp",
    "scatter",
    "pragmatic",
    "pg soft",
    "zeus",
    "olympus",
    "sbobet",
    "link alternatif",
    "deposit",
    "withdraw",
    "qris",
    "dana",
];

const AGGREGATOR_DOMAINS: [&str; 12] = [
    "wikipedia.org",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "tiktok.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "linkedin.com",
    "github.com",
    "medium.com",
    "pinterest.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrawlConfig {
    pub api_base: String,
    pub api_key: Option<String>,
    pub search_timeout_ms: u64,
    pub scrape_timeout_ms: u64,
}

impl FirecrawlConfig {
    pub fn resolve(override_key: Option<&str>) -> Self {
        let api_base = std::env::var("H303_FIRECRAWL_BASE_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_FIRECRAWL_BASE.to_string());

        let api_key = resolve_firecrawl_key(override_key);
        Self {
            api_base,
            api_key,
            search_timeout_ms: 15_000,
            scrape_timeout_ms: 25_000,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
    }

    pub fn is_mock_base(&self) -> bool {
        self.api_base.starts_with("http://127.0.0.1")
            || self.api_base.starts_with("http://localhost")
            || self.api_base.starts_with("http://[::1]")
    }
}

pub fn resolve_firecrawl_key(override_key: Option<&str>) -> Option<String> {
    if let Some(raw) = override_key {
        let t = raw.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Ok(raw) = std::env::var("FIRECRAWL_API_KEY") {
        let t = raw.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }

    let mut env_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        env_candidates.push(cwd.join(".env"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        env_candidates.push(dir.join(".env"));
        if let Some(p1) = dir.parent() {
            env_candidates.push(p1.join(".env"));
            if let Some(p2) = p1.parent() {
                env_candidates.push(p2.join(".env"));
            }
        }
    }
    env_candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".env"));

    for path in env_candidates {
        if let Some(key) = read_dotenv_key(&path, "FIRECRAWL_API_KEY") {
            return Some(key);
        }
    }
    None
}

fn read_dotenv_key(path: &Path, key_name: &str) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        if let Some((k, v)) = cleaned.split_once('=')
            && k.trim() == key_name
        {
            let val = v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if !val.is_empty() && !val.contains("your-firecrawl") {
                return Some(val);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchCandidate {
    pub url: String,
    pub seed_domain: String,
    pub title: String,
    pub description: String,
    pub score: f64,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirecrawlScrapeResult {
    pub url: String,
    pub title: Option<String>,
    pub http_status: Option<u16>,
    pub markdown: String,
    pub links: Vec<String>,
    pub keywords: Vec<String>,
    pub og_image: Option<String>,
    pub screenshot_bytes: Option<Vec<u8>>,
    pub screenshot_mime: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageSignals {
    pub ocr_text: String,
    pub extracted_domains: Vec<String>,
    pub extracted_urls: Vec<String>,
    pub extracted_keywords: Vec<String>,
    pub search_queries: Vec<String>,
    pub filename_clues: String,
}

#[derive(Debug, Clone)]
pub struct DataToImageResult {
    pub resolved_url: String,
    pub seed_domain: String,
    pub source_stage: String,
    pub image_bytes: Vec<u8>,
    pub image_mime: String,
    pub timestamp_wib: String,
    pub candidates: Vec<SearchCandidate>,
    pub page_title: Option<String>,
    pub http_status: Option<u16>,
    pub keywords: Vec<String>,
    pub links: Vec<String>,
    pub pipeline_log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageToUrlResult {
    pub ocr_text: String,
    pub extracted_domains: Vec<String>,
    pub extracted_urls: Vec<String>,
    pub extracted_keywords: Vec<String>,
    pub search_queries: Vec<String>,
    pub candidates: Vec<SearchCandidate>,
    pub best_match: Option<SearchCandidate>,
    pub enriched_title: Option<String>,
    pub enriched_http_status: Option<u16>,
    pub enriched_keywords: Vec<String>,
    pub enriched_links: Vec<String>,
    pub pipeline_log: Vec<String>,
}

pub fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub fn extension_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        _ => "png",
    }
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("Invalid base64 byte: 0x{b:02x}")),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn decode_data_image_uri(raw: &str) -> Option<(Vec<u8>, String)> {
    let rest = raw.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    if !meta.to_ascii_lowercase().contains(";base64") {
        return None;
    }
    let bytes = decode_base64(data).ok()?;
    let mime = detect_image_mime(&bytes)?.to_string();
    Some((bytes, mime))
}

fn score_candidate(seed_domain: &str, url: &str, title: &str, desc: &str, base_bonus: f64) -> f64 {
    let mut score = base_bonus;
    let lower = format!("{url} {title} {desc}").to_ascii_lowercase();
    if AGGREGATOR_DOMAINS
        .iter()
        .any(|agg| seed_domain == *agg || seed_domain.ends_with(&format!(".{agg}")))
    {
        score -= 4.0;
    } else {
        score += 2.0;
    }
    if let Ok(parsed) = Url::parse(url)
        && (parsed.path() == "/" || parsed.path().is_empty())
    {
        score += 1.5;
    }
    for kw in JUDOL_SIGNAL_WORDS {
        if lower.contains(kw) {
            score += 0.6;
        }
    }
    score
}

fn parse_search_items(json_val: &Value, source_label: &str) -> Vec<SearchCandidate> {
    let items_opt = json_val
        .get("data")
        .and_then(|d| {
            if d.is_array() {
                d.as_array()
            } else {
                d.get("web").and_then(Value::as_array)
            }
        });

    let Some(items) = items_opt else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let Some(raw_url) = item.get("url").and_then(Value::as_str) else {
            continue;
        };
        let Ok(norm) = normalize_seed_domain(raw_url) else {
            continue;
        };
        if norm.seed_domain.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let rank_bonus = (10.0 - (idx as f64 * 0.5)).max(1.0);
        let score = score_candidate(&norm.seed_domain, raw_url, &title, &description, rank_bonus);
        out.push(SearchCandidate {
            url: raw_url.to_string(),
            seed_domain: norm.seed_domain,
            title,
            description,
            score,
            source: source_label.to_string(),
        });
    }
    out
}

pub fn merge_and_rank_candidates(items: Vec<SearchCandidate>) -> Vec<SearchCandidate> {
    let mut by_domain: HashMap<String, SearchCandidate> = HashMap::new();
    for item in items {
        let replace = match by_domain.get(&item.seed_domain) {
            Some(existing) => item.score > existing.score,
            None => true,
        };
        if replace {
            by_domain.insert(item.seed_domain.clone(), item);
        }
    }
    let mut merged: Vec<SearchCandidate> = by_domain.into_values().collect();
    merged.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.seed_domain.cmp(&b.seed_domain))
    });
    merged
}

pub async fn firecrawl_search(
    fc_cfg: &FirecrawlConfig,
    query: &str,
    limit: usize,
) -> Result<Vec<SearchCandidate>, String> {
    let key = fc_cfg
        .api_key
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .ok_or_else(|| "FIRECRAWL_API_KEY belum dikonfigurasi".to_string())?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(fc_cfg.search_timeout_ms))
        .user_agent("Hackathon303-SmartFinder/1.0")
        .build()
        .map_err(|e| format!("Gagal membuat HTTP client Firecrawl: {e}"))?;

    let payload = json!({
        "query": query,
        "limit": limit.clamp(1, 10),
    });

    let endpoints = [
        ("firecrawl_v2_search", format!("{}/v2/search", fc_cfg.api_base)),
        ("firecrawl_v1_search", format!("{}/v1/search", fc_cfg.api_base)),
    ];

    let mut last_err = String::new();
    for (label, endpoint) in endpoints {
        let resp = client
            .post(&endpoint)
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .json(&payload)
            .send()
            .await;

        match resp {
            Ok(r) => {
                let status = r.status();
                let body: Value = r.json().await.unwrap_or(Value::Null);
                if status.is_success() && body.get("success").and_then(Value::as_bool) != Some(false) {
                    let parsed = parse_search_items(&body, label);
                    return Ok(merge_and_rank_candidates(parsed));
                }
                let err_msg = body
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error");
                last_err = format!("{endpoint} -> HTTP {status}: {err_msg}");
            }
            Err(err) => {
                last_err = format!("{endpoint} error: {err}");
            }
        }
    }

    Err(last_err)
}

async fn download_image_bytes(
    url_str: &str,
    allowlist: &MockLoopbackAllowlist,
    timeout_ms: u64,
) -> Result<(Vec<u8>, String), String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("URL gambar tidak valid: {e}"))?;
    validate_outbound_url(&parsed, Some(allowlist)).map_err(|e| e.to_string())?;

    if !allowlist.is_allowed_mock_url(&parsed)
        && let Some(host) = parsed.host_str()
        && let Some(port) = parsed.port_or_known_default()
    {
        resolve_and_validate_host(host, port)
            .await
            .map_err(|e| e.to_string())?;
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .user_agent("Hackathon303-SmartFinder/1.0")
        .build()
        .map_err(|e| format!("Gagal inisialisasi image HTTP client: {e}"))?;

    let resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| format!("Gagal mengunduh gambar: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Unduh gambar gagal dengan HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Gagal membaca body gambar: {e}"))?
        .to_vec();
    if bytes.len() > 10 * 1024 * 1024 {
        return Err("Ukuran gambar melebihi batas 10 MB".to_string());
    }
    let mime = detect_image_mime(&bytes)
        .ok_or_else(|| "File yang diunduh bukan gambar PNG/JPEG/WebP yang valid".to_string())?
        .to_string();
    Ok((bytes, mime))
}

fn extract_keywords_from_text(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut found = Vec::new();
    for kw in JUDOL_SIGNAL_WORDS {
        if lower.contains(kw) {
            found.push(kw.to_string());
        }
    }
    found
}

pub async fn firecrawl_scrape(
    fc_cfg: &FirecrawlConfig,
    target_url: &str,
    osint_cfg: &OsintConfig,
) -> Result<FirecrawlScrapeResult, String> {
    let key = fc_cfg
        .api_key
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .ok_or_else(|| "FIRECRAWL_API_KEY belum dikonfigurasi".to_string())?;

    let parsed_target = Url::parse(target_url)
        .map_err(|e| format!("URL target tidak valid '{target_url}': {e}"))?;
    let allowlist = osint_cfg.build_http_allowlist();
    validate_outbound_url(&parsed_target, Some(&allowlist)).map_err(|e| e.to_string())?;
    if !is_r4_safe_probe_path(parsed_target.path()) {
        return Err(format!(
            "R4 guardrail memblokir path sensitif: {}",
            parsed_target.path()
        ));
    }
    if !fc_cfg.is_mock_base()
        && !allowlist.is_allowed_mock_url(&parsed_target)
        && let Some(host) = parsed_target.host_str()
        && let Some(port) = parsed_target.port_or_known_default()
    {
        resolve_and_validate_host(host, port)
            .await
            .map_err(|e| e.to_string())?;
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(fc_cfg.scrape_timeout_ms))
        .user_agent("Hackathon303-SmartFinder/1.0")
        .build()
        .map_err(|e| format!("Gagal membuat HTTP client Firecrawl: {e}"))?;

    let payload = json!({
        "url": parsed_target.as_str(),
        "formats": ["screenshot", "markdown", "links"],
    });

    let endpoints = [
        format!("{}/v2/scrape", fc_cfg.api_base),
        format!("{}/v1/scrape", fc_cfg.api_base),
    ];

    let mut last_err = String::new();
    let mut mock_allow = MockLoopbackAllowlist::from_urls(
        fc_cfg.is_mock_base() || osint_cfg.allow_mock_loopback,
        [fc_cfg.api_base.as_str(), osint_cfg.http_base_url.as_deref().unwrap_or("")],
    );
    let _ = &mut mock_allow;

    for endpoint in endpoints {
        let resp = client
            .post(&endpoint)
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .header(header::CONTENT_TYPE, "application/json")
            .json(&payload)
            .send()
            .await;

        match resp {
            Ok(r) => {
                let status = r.status();
                let body: Value = r.json().await.unwrap_or(Value::Null);
                if !status.is_success() || body.get("success").and_then(Value::as_bool) == Some(false) {
                    let msg = body
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("scrape error");
                    last_err = format!("{endpoint} -> HTTP {status}: {msg}");
                    continue;
                }

                let Some(data) = body.get("data") else {
                    last_err = format!("{endpoint} missing data payload");
                    continue;
                };

                let meta = data.get("metadata").unwrap_or(&Value::Null);
                let title = meta
                    .get("title")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let http_status = meta
                    .get("statusCode")
                    .and_then(Value::as_u64)
                    .map(|c| c as u16);
                let og_image = meta
                    .get("ogImage")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());

                let markdown = data
                    .get("markdown")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let links: Vec<String> = data
                    .get("links")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .take(40)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let keywords = extract_keywords_from_text(&format!(
                    "{} {}",
                    title.as_deref().unwrap_or(""),
                    markdown
                ));

                let mut screenshot_bytes = None;
                let mut screenshot_mime = None;
                if let Some(shot_str) = data.get("screenshot").and_then(Value::as_str) {
                    if let Some((bytes, mime)) = decode_data_image_uri(shot_str) {
                        screenshot_bytes = Some(bytes);
                        screenshot_mime = Some(mime);
                    } else if shot_str.starts_with("http://") || shot_str.starts_with("https://") {
                        if let Ok((bytes, mime)) =
                            download_image_bytes(shot_str, &mock_allow, 15_000).await
                        {
                            screenshot_bytes = Some(bytes);
                            screenshot_mime = Some(mime);
                        }
                    }
                }

                return Ok(FirecrawlScrapeResult {
                    url: parsed_target.to_string(),
                    title,
                    http_status,
                    markdown,
                    links,
                    keywords,
                    og_image,
                    screenshot_bytes,
                    screenshot_mime,
                });
            }
            Err(err) => {
                last_err = format!("{endpoint} error: {err}");
            }
        }
    }

    Err(last_err)
}

async fn run_local_ocr(image_bytes: &[u8], mime: &str) -> Result<String, String> {
    let seq = OCR_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let ext = extension_for_mime(mime);
    let tmp_dir = std::env::temp_dir().join(format!(
        "h303_ocr_{}_{}",
        std::process::id(),
        seq
    ));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Gagal membuat folder temp OCR: {e}"))?;
    let img_path = tmp_dir.join(format!("input.{ext}"));
    std::fs::write(&img_path, image_bytes)
        .map_err(|e| format!("Gagal menulis gambar temp OCR: {e}"))?;

    #[cfg(not(target_os = "windows"))]
    {
        let mut cmd = tokio::process::Command::new("tesseract");
        cmd.arg(&img_path)
            .args(["stdout", "-l", "eng"])
            .kill_on_drop(true);
        let res = tokio::time::timeout(Duration::from_secs(15), cmd.output()).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let output = res
            .map_err(|_| "Tesseract OCR timeout (15s)".to_string())?
            .map_err(|e| format!("Tesseract OCR tidak tersedia ({e}); pasang paket tesseract-ocr jika butuh OCR di Linux"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Tesseract OCR error: {}",
                stderr.chars().take(240).collect::<String>()
            ));
        }
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
    }

    #[cfg(target_os = "windows")]
    {
        let ps_script = r#"
$ErrorActionPreference = 'Stop'
$imgPath = $env:H303_OCR_IMG
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function AwaitOp($op, [Type]$t) {
  $m = $asTaskGeneric.MakeGenericMethod($t)
  $task = $m.Invoke($null, @($op))
  $task.GetAwaiter().GetResult()
}
$file = AwaitOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = AwaitOp ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = AwaitOp ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = AwaitOp ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $engine) { $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new('en-US')) }
$result = AwaitOp ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
Write-Output $result.Text
"#;

        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .env("H303_OCR_IMG", &img_path)
            .kill_on_drop(true);

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);

        let res = tokio::time::timeout(Duration::from_secs(15), cmd.output()).await;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let output = res
            .map_err(|_| "Windows OCR timeout (15s)".to_string())?
            .map_err(|e| format!("Gagal menjalankan PowerShell OCR: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "OCR error: {}",
                stderr.chars().take(240).collect::<String>()
            ));
        }

        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(text)
    }
}

fn extract_ascii_runs(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut cur = Vec::new();
    for &b in bytes.iter().take(65_536) {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 5 {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&String::from_utf8_lossy(&cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= 5 {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&String::from_utf8_lossy(&cur));
    }
    out
}

pub fn build_image_signals(
    ocr_text: &str,
    image_bytes: &[u8],
    filename: &str,
    hint_query: Option<&str>,
) -> ImageSignals {
    let hint = hint_query.unwrap_or("").trim();
    let ascii_meta = extract_ascii_runs(image_bytes);
    let combined = format!("{hint}\n{filename}\n{ocr_text}\n{ascii_meta}");

    let mut extracted_urls = Vec::new();
    let mut seen_urls = HashSet::new();
    for m in URL_RE.find_iter(&combined) {
        let u = m.as_str().trim_end_matches([',', '.', ')', ']']).to_string();
        if seen_urls.insert(u.to_ascii_lowercase()) {
            extracted_urls.push(u);
        }
    }

    let mut extracted_domains = Vec::new();
    let mut seen_domains = HashSet::new();
    for raw_url in &extracted_urls {
        if let Ok(norm) = normalize_seed_domain(raw_url)
            && !norm.seed_domain.is_empty()
            && seen_domains.insert(norm.seed_domain.clone())
        {
            extracted_domains.push(norm.seed_domain);
        }
    }
    for m in DOMAIN_RE.find_iter(&combined) {
        let candidate = m.as_str();
        if let Ok(norm) = normalize_seed_domain(candidate)
            && !norm.seed_domain.is_empty()
            && !norm.seed_domain.eq_ignore_ascii_case("w3.org")
            && seen_domains.insert(norm.seed_domain.clone())
        {
            extracted_domains.push(norm.seed_domain);
        }
    }

    let extracted_keywords = extract_keywords_from_text(&combined);

    let mut search_queries = Vec::new();
    let mut seen_q = HashSet::new();
    let mut push_query = |q: String| {
        let trimmed = q.split_whitespace().collect::<Vec<_>>().join(" ");
        if trimmed.len() >= 3 && seen_q.insert(trimmed.to_ascii_lowercase()) {
            search_queries.push(trimmed);
        }
    };

    if !hint.is_empty() {
        push_query(hint.to_string());
    }
    for dom in &extracted_domains {
        push_query(dom.clone());
    }
    if !ocr_text.trim().is_empty() {
        let ocr_line: String = ocr_text
            .lines()
            .map(str::trim)
            .filter(|l| l.len() >= 3 && !l.eq_ignore_ascii_case("ihdr") && !l.eq_ignore_ascii_case("iend"))
            .take(4)
            .collect::<Vec<_>>()
            .join(" ");
        if !ocr_line.is_empty() {
            let capped: String = ocr_line.chars().take(120).collect();
            push_query(capped);
        }
    }
    if !extracted_keywords.is_empty() {
        push_query(extracted_keywords.iter().take(4).cloned().collect::<Vec<_>>().join(" "));
    }
    let clean_name: String = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .replace(['_', '-'], " ");
    let name_words: String = clean_name
        .split_whitespace()
        .filter(|w| w.len() >= 3 && !w.chars().all(|c| c.is_ascii_digit()))
        .take(5)
        .collect::<Vec<_>>()
        .join(" ");
    drop(push_query);
    if search_queries.is_empty()
        && name_words.len() >= 3
        && name_words.to_ascii_lowercase() != "input"
    {
        search_queries.push(name_words.clone());
    }

    ImageSignals {
        ocr_text: ocr_text.to_string(),
        extracted_domains,
        extracted_urls,
        extracted_keywords,
        search_queries,
        filename_clues: name_words,
    }
}

pub async fn extract_image_signals(
    image_bytes: &[u8],
    mime: &str,
    filename: &str,
    hint_query: Option<&str>,
) -> (ImageSignals, Vec<String>) {
    let mut logs = Vec::new();
    let ocr_text = match run_local_ocr(image_bytes, mime).await {
        Ok(text) => {
            if text.is_empty() {
                logs.push("OCR selesai: tidak ada teks terbaca.".to_string());
            } else {
                logs.push(format!("OCR membaca {} karakter teks.", text.len()));
            }
            text
        }
        Err(err) => {
            logs.push(format!("OCR dilewati: {err}"));
            String::new()
        }
    };
    let signals = build_image_signals(&ocr_text, image_bytes, filename, hint_query);
    (signals, logs)
}

async fn try_fetch_og_image(
    target_url: &str,
    osint_cfg: &OsintConfig,
) -> Result<(Vec<u8>, String, Option<String>, Option<u16>), String> {
    let parsed = Url::parse(target_url).map_err(|e| format!("URL tidak valid: {e}"))?;
    let allowlist = osint_cfg.build_http_allowlist();
    validate_outbound_url(&parsed, Some(&allowlist)).map_err(|e| e.to_string())?;
    if !is_r4_safe_probe_path(parsed.path()) {
        return Err("R4 policy memblokir path sensitif".to_string());
    }
    if !allowlist.is_allowed_mock_url(&parsed)
        && let Some(host) = parsed.host_str()
        && let Some(port) = parsed.port_or_known_default()
    {
        resolve_and_validate_host(host, port)
            .await
            .map_err(|e| e.to_string())?;
    }

    let client = build_http_client(osint_cfg).map_err(|e| e.to_string())?;
    let resp = client
        .get(parsed.clone())
        .send()
        .await
        .map_err(|e| format!("HTTP GET gagal: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Gagal membaca HTML target: {e}"))?;

    let title = HTML_TITLE_RE
        .captures(&body)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty());

    let og_raw = OG_IMAGE_RE
        .captures(&body)
        .and_then(|c| c.get(1).or_else(|| c.get(2)))
        .map(|m| m.as_str().trim().to_string())
        .ok_or_else(|| "Tidak ada tag meta og:image / twitter:image pada halaman".to_string())?;

    let abs_img = parsed
        .join(&og_raw)
        .map_err(|e| format!("URL og:image tidak valid: {e}"))?;
    let (bytes, mime) = download_image_bytes(abs_img.as_str(), &allowlist, 10_000).await?;
    Ok((bytes, mime, title, Some(status)))
}

fn looks_like_url_or_domain(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t.contains(' ') {
        return false;
    }
    if t.to_ascii_lowercase().starts_with("http://") || t.to_ascii_lowercase().starts_with("https://") {
        return true;
    }
    t.contains('.') && normalize_seed_domain(t).is_ok_and(|n| !n.seed_domain.is_empty())
}

pub async fn find_image_for_data(
    query_or_url: &str,
    nama_situs: Option<&str>,
    fc_cfg: &FirecrawlConfig,
    osint_cfg: &OsintConfig,
) -> Result<DataToImageResult, String> {
    let raw_input = query_or_url.trim();
    let mut log = Vec::new();
    let mut candidates = Vec::new();

    let (resolved_url, seed_domain) = if looks_like_url_or_domain(raw_input) {
        let norm = normalize_seed_domain(raw_input)
            .map_err(|e| format!("Domain/URL tidak valid '{raw_input}': {e}"))?;
        let url_str = if raw_input.to_ascii_lowercase().starts_with("http://")
            || raw_input.to_ascii_lowercase().starts_with("https://")
        {
            raw_input.to_string()
        } else {
            format!("https://{}/", norm.seed_domain)
        };
        log.push(format!("Target langsung digunakan: {url_str} (seed_domain: {})", norm.seed_domain));
        (url_str, norm.seed_domain)
    } else {
        let search_q = if !raw_input.is_empty() {
            raw_input.to_string()
        } else if let Some(ns) = nama_situs.map(str::trim).filter(|s| !s.is_empty()) {
            ns.to_string()
        } else {
            return Err("Masukkan query, nama situs, domain, atau URL terlebih dahulu.".to_string());
        };

        log.push(format!("Mencari URL via Firecrawl Search untuk query: \"{search_q}\""));
        candidates = firecrawl_search(fc_cfg, &search_q, 5).await?;
        let best = candidates
            .first()
            .ok_or_else(|| format!("Tidak ditemukan kandidat URL dari Firecrawl untuk \"{search_q}\""))?;
        log.push(format!("Kandidat terbaik ditemukan: {} ({})", best.url, best.seed_domain));
        (best.url.clone(), best.seed_domain.clone())
    };

    let mut page_title = None;
    let mut http_status = None;
    let mut keywords = Vec::new();
    let mut links = Vec::new();

    // Stage 1: Firecrawl /v2/scrape screenshot
    let target_parsed = Url::parse(&resolved_url).ok();
    let target_is_local_mock = target_parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .is_some_and(|h| h == "127.0.0.1" || h == "localhost");

    if fc_cfg.is_configured() && (!target_is_local_mock || fc_cfg.is_mock_base()) {
        match firecrawl_scrape(fc_cfg, &resolved_url, osint_cfg).await {
            Ok(scrape) => {
                page_title = scrape.title.clone();
                http_status = scrape.http_status;
                keywords = scrape.keywords.clone();
                links = scrape.links.clone();
                if let (Some(bytes), Some(mime)) = (scrape.screenshot_bytes, scrape.screenshot_mime) {
                    log.push(format!("Berhasil mengambil screenshot via Firecrawl ({} bytes, {mime}).", bytes.len()));
                    return Ok(DataToImageResult {
                        resolved_url,
                        seed_domain,
                        source_stage: "firecrawl_scrape".to_string(),
                        image_bytes: bytes,
                        image_mime: mime,
                        timestamp_wib: current_wib_timestamp(),
                        candidates,
                        page_title,
                        http_status,
                        keywords,
                        links,
                        pipeline_log: log,
                    });
                }
                log.push("Firecrawl scrape berhasil, namun tidak menyertakan gambar screenshot; lanjut ke browser lokal.".to_string());
            }
            Err(err) => {
                log.push(format!("Firecrawl scrape gagal ({err}); lanjut fallback Chrome/Edge lokal."));
            }
        }
    } else if !fc_cfg.is_configured() {
        log.push("FIRECRAWL_API_KEY tidak diset; melewati Firecrawl scrape dan langsung memakai browser lokal.".to_string());
    } else {
        log.push("Target memakai endpoint mock lokal; langsung memakai Chrome/Edge lokal.".to_string());
    }

    // Stage 2: Local Headless Chrome/Edge screenshot
    let browser_url = resolve_browser_target_url(&seed_domain, &resolved_url, osint_cfg);
    let ss_cfg = ScreenshotConfig::default();
    match capture_url_screenshot(&browser_url, osint_cfg, &ss_cfg).await {
        Ok(cap) => {
            log.push(format!("Berhasil menangkap screenshot via headless browser lokal ({} bytes).", cap.png_bytes.len()));
            return Ok(DataToImageResult {
                resolved_url,
                seed_domain,
                source_stage: "headless_chrome".to_string(),
                image_bytes: cap.png_bytes,
                image_mime: "image/png".to_string(),
                timestamp_wib: cap.timestamp_wib,
                candidates,
                page_title,
                http_status,
                keywords,
                links,
                pipeline_log: log,
            });
        }
        Err(err) => {
            log.push(format!("Headless browser gagal ({err}); mencoba fallback meta og:image."));
        }
    }

    // Stage 3: Passive HTML og:image fallback
    match try_fetch_og_image(&browser_url, osint_cfg).await {
        Ok((bytes, mime, title, status)) => {
            if page_title.is_none() {
                page_title = title;
            }
            if http_status.is_none() {
                http_status = status;
            }
            log.push(format!("Berhasil mengambil gambar og:image ({} bytes, {mime}).", bytes.len()));
            Ok(DataToImageResult {
                resolved_url,
                seed_domain,
                source_stage: "html_og_image".to_string(),
                image_bytes: bytes,
                image_mime: mime,
                timestamp_wib: current_wib_timestamp(),
                candidates,
                page_title,
                http_status,
                keywords,
                links,
                pipeline_log: log,
            })
        }
        Err(err) => {
            log.push(format!("Fallback og:image gagal ({err})."));
            Err(format!("Semua metode pencarian gambar gagal untuk {resolved_url}: {}", log.join(" | ")))
        }
    }
}

pub async fn find_url_for_image(
    image_bytes: &[u8],
    mime: &str,
    filename: &str,
    hint_query: Option<&str>,
    fc_cfg: &FirecrawlConfig,
    osint_cfg: &OsintConfig,
) -> Result<ImageToUrlResult, String> {
    let (signals, mut log) = extract_image_signals(image_bytes, mime, filename, hint_query).await;
    let mut all_candidates = Vec::new();

    for dom in &signals.extracted_domains {
        all_candidates.push(SearchCandidate {
            url: format!("https://{dom}/"),
            seed_domain: dom.clone(),
            title: format!("Terdeteksi langsung di gambar/OCR: {dom}"),
            description: "Diekstrak langsung dari teks gambar / OCR / metadata".to_string(),
            score: 12.0,
            source: "ocr_direct_domain".to_string(),
        });
    }

    if fc_cfg.is_configured() {
        if signals.search_queries.is_empty() {
            log.push("Tidak ada teks/domain/petunjuk dari gambar untuk dicari di Firecrawl.".to_string());
        } else {
            for query in signals.search_queries.iter().take(2) {
                match firecrawl_search(fc_cfg, query, 5).await {
                    Ok(mut hits) => {
                        log.push(format!("Firecrawl Search \"{query}\" -> {} kandidat.", hits.len()));
                        all_candidates.append(&mut hits);
                    }
                    Err(err) => {
                        log.push(format!("Firecrawl Search \"{query}\" gagal: {err}"));
                    }
                }
            }
        }
    } else {
        log.push("FIRECRAWL_API_KEY tidak diset; hanya menggunakan domain yang terdeteksi dari OCR.".to_string());
    }

    let ranked = merge_and_rank_candidates(all_candidates);
    let best_match = ranked.first().cloned();

    let mut enriched_title = None;
    let mut enriched_http_status = None;
    let mut enriched_keywords = signals.extracted_keywords.clone();
    let mut enriched_links = Vec::new();

    if let Some(best) = &best_match
        && fc_cfg.is_configured()
    {
        let best_is_mock = best.url.starts_with("http://127.0.0.1") || best.url.starts_with("http://localhost");
        if !best_is_mock || fc_cfg.is_mock_base() {
            match firecrawl_scrape(fc_cfg, &best.url, osint_cfg).await {
                Ok(scrape) => {
                    enriched_title = scrape.title;
                    enriched_http_status = scrape.http_status;
                    for kw in scrape.keywords {
                        if !enriched_keywords.contains(&kw) {
                            enriched_keywords.push(kw);
                        }
                    }
                    enriched_links = scrape.links;
                    log.push(format!("Enrichment Firecrawl scrape pada {} berhasil.", best.seed_domain));
                }
                Err(err) => {
                    log.push(format!("Enrichment scrape pada {} dilewati: {err}", best.url));
                }
            }
        }
    }

    Ok(ImageToUrlResult {
        ocr_text: signals.ocr_text,
        extracted_domains: signals.extracted_domains,
        extracted_urls: signals.extracted_urls,
        extracted_keywords: signals.extracted_keywords,
        search_queries: signals.search_queries,
        candidates: ranked,
        best_match,
        enriched_title,
        enriched_http_status,
        enriched_keywords,
        enriched_links,
        pipeline_log: log,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::post};

    #[test]
    fn base64_and_mime_detection_work() {
        let png_stub = b"\x89PNG\r\n\x1a\nhello";
        assert_eq!(detect_image_mime(png_stub), Some("image/png"));
        assert_eq!(detect_image_mime(b"\xFF\xD8\xFF\xE0jpg"), Some("image/jpeg"));
        assert_eq!(detect_image_mime(b"RIFF1234WEBP"), Some("image/webp"));
        assert_eq!(detect_image_mime(b"not-an-image"), None);

        // "Hello!" -> "SGVsbG8h"
        let decoded = decode_base64("SGVsbG8h").unwrap();
        assert_eq!(decoded, b"Hello!");

        let data_uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==";
        let (bytes, mime) = decode_data_image_uri(data_uri).unwrap();
        assert_eq!(mime, "image/png");
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn builds_signals_and_ranks_candidates() {
        let sig = build_image_signals(
            "Promo Slot Gacor Maxwin\nKunjungi https://WWW.SlotGacor88.COM/promo",
            b"",
            "bukti_toto303.png",
            None,
        );
        assert!(sig.extracted_domains.contains(&"slotgacor88.com".to_string()));
        assert!(sig.extracted_keywords.contains(&"slot gacor".to_string()));
        assert!(sig.extracted_keywords.contains(&"maxwin".to_string()));
        assert!(!sig.search_queries.is_empty());

        let ranked = merge_and_rank_candidates(vec![
            SearchCandidate {
                url: "https://en.wikipedia.org/wiki/Slot".to_string(),
                seed_domain: "en.wikipedia.org".to_string(),
                title: "Wiki".to_string(),
                description: "".to_string(),
                score: score_candidate("en.wikipedia.org", "https://en.wikipedia.org/wiki/Slot", "Wiki", "", 10.0),
                source: "test".to_string(),
            },
            SearchCandidate {
                url: "https://slotgacor88.com/".to_string(),
                seed_domain: "slotgacor88.com".to_string(),
                title: "Slot Gacor Resmi".to_string(),
                description: "Deposit QRIS".to_string(),
                score: score_candidate("slotgacor88.com", "https://slotgacor88.com/", "Slot Gacor Resmi", "Deposit QRIS", 9.0),
                source: "test".to_string(),
            },
        ]);
        assert_eq!(ranked[0].seed_domain, "slotgacor88.com");
    }

    #[tokio::test]
    async fn mock_firecrawl_search_and_scrape_end_to_end() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let app = Router::new()
            .route(
                "/v2/search",
                post(|| async {
                    axum::Json(json!({
                        "success": true,
                        "data": {
                            "web": [
                                {
                                    "url": "https://93.184.216.34/",
                                    "title": "IP result"
                                },
                                {
                                    "url": "https://example.com/",
                                    "title": "Example Domain",
                                    "description": "Official example site"
                                }
                            ]
                        }
                    }))
                }),
            )
            .route(
                "/v2/scrape",
                post(|| async {
                    axum::Json(json!({
                        "success": true,
                        "data": {
                            "markdown": "# Example Domain\nSlot gacor mock",
                            "links": ["https://example.com/about"],
                            "screenshot": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
                            "metadata": {
                                "title": "Example Domain",
                                "statusCode": 200
                            }
                        }
                    }))
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let fc_cfg = FirecrawlConfig {
            api_base: format!("http://{addr}"),
            api_key: Some("fc-unit-test-dummy".to_string()),
            search_timeout_ms: 5_000,
            scrape_timeout_ms: 5_000,
        };
        let osint_cfg = OsintConfig::default();

        let img_res = find_image_for_data("Example Domain", None, &fc_cfg, &osint_cfg)
            .await
            .expect("find_image_for_data should succeed against mock Firecrawl");
        assert_eq!(img_res.seed_domain, "example.com");
        assert_eq!(img_res.source_stage, "firecrawl_scrape");
        assert_eq!(img_res.image_mime, "image/png");
        assert!(img_res.image_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let url_res = find_url_for_image(
            &img_res.image_bytes,
            "image/png",
            "example_hint.png",
            Some("Example Domain"),
            &fc_cfg,
            &osint_cfg,
        )
        .await
        .expect("find_url_for_image should succeed");
        assert_eq!(
            url_res.best_match.as_ref().map(|b| b.seed_domain.as_str()),
            Some("example.com")
        );
        assert_eq!(url_res.enriched_title.as_deref(), Some("Example Domain"));
    }
}
