use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::process::Command;
use url::Url;

use crate::osint::OsintConfig;
use crate::safety::{is_r4_safe_probe_path, resolve_and_validate_host, validate_outbound_url};
use crate::template::current_wib_timestamp;

static SCREENSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshotConfig {
    pub timeout_ms: u64,
    pub virtual_time_budget_ms: u64,
    pub width: u32,
    pub height: u32,
    pub max_concurrency: usize,
}

impl Default for ScreenshotConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 12_000,
            virtual_time_budget_ms: 2_500,
            width: 1280,
            height: 720,
            max_concurrency: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshotCapture {
    pub png_bytes: Vec<u8>,
    pub captured_url: String,
    pub timestamp_wib: String,
    pub browser_path: PathBuf,
}

pub fn find_browser_binary() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("H303_BROWSER_PATH") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
        if let Ok(base) = std::env::var(var) {
            let root = PathBuf::from(base);
            candidates.push(root.join("Google\\Chrome\\Application\\chrome.exe"));
            candidates.push(root.join("Microsoft\\Edge\\Application\\msedge.exe"));
            candidates.push(root.join("Chromium\\Application\\chrome.exe"));
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        for p in [
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/snap/bin/chromium",
            "/usr/bin/microsoft-edge",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

struct TempScreenshotDir {
    dir: PathBuf,
}

impl TempScreenshotDir {
    fn new() -> Result<Self, std::io::Error> {
        let seq = SCREENSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "h303_shot_{}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_millis(),
            seq
        ));
        std::fs::create_dir_all(&dir)?;
        std::fs::create_dir_all(dir.join("profile"))?;
        Ok(Self { dir })
    }

    fn png_path(&self) -> PathBuf {
        self.dir.join("capture.png")
    }

    fn profile_path(&self) -> PathBuf {
        self.dir.join("profile")
    }
}

impl Drop for TempScreenshotDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn resolve_browser_target_url(
    seed_domain: &str,
    observed_url: &str,
    osint_config: &OsintConfig,
) -> String {
    if let Some(base) = &osint_config.http_base_url {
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

pub async fn capture_url_screenshot(
    target_url: &str,
    osint_config: &OsintConfig,
    ss_cfg: &ScreenshotConfig,
) -> Result<ScreenshotCapture, String> {
    let browser_path = find_browser_binary().ok_or_else(|| {
        "Headless browser (Chrome/Edge) tidak ditemukan. Set H303_BROWSER_PATH jika lokasi berbeda."
            .to_string()
    })?;

    let parsed = Url::parse(target_url)
        .map_err(|e| format!("URL screenshot tidak valid '{target_url}': {e}"))?;

    let allowlist = osint_config.build_http_allowlist();
    validate_outbound_url(&parsed, Some(&allowlist)).map_err(|e| e.to_string())?;
    if !is_r4_safe_probe_path(parsed.path()) {
        return Err(format!(
            "R4 guardrail memblokir path sensitif pada URL screenshot: {}",
            parsed.path()
        ));
    }

    if !allowlist.is_allowed_mock_url(&parsed)
        && let Some(host) = parsed.host_str()
        && let Some(port) = parsed.port_or_known_default()
    {
        resolve_and_validate_host(host, port)
            .await
            .map_err(|e| e.to_string())?;
    }

    let temp_dir = TempScreenshotDir::new()
        .map_err(|e| format!("Gagal membuat folder sementara screenshot: {e}"))?;
    let png_path = temp_dir.png_path();
    let profile_path = temp_dir.profile_path();

    let screenshot_arg = format!("--screenshot={}", png_path.display());
    let user_data_arg = format!("--user-data-dir={}", profile_path.display());
    let window_arg = format!("--window-size={},{}", ss_cfg.width, ss_cfg.height);
    let budget_arg = format!("--virtual-time-budget={}", ss_cfg.virtual_time_budget_ms);

    let mut cmd = Command::new(&browser_path);
    cmd.args([
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--hide-scrollbars",
        "--mute-audio",
        "--ignore-certificate-errors",
        &window_arg,
        &budget_arg,
        &user_data_arg,
        &screenshot_arg,
        parsed.as_str(),
    ])
    .kill_on_drop(true);

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = tokio::time::timeout(
        Duration::from_millis(ss_cfg.timeout_ms),
        cmd.output(),
    )
    .await
    .map_err(|_| format!("Timeout screenshot ({} ms) untuk {parsed}", ss_cfg.timeout_ms))?
    .map_err(|e| format!("Gagal menjalankan browser '{}': {e}", browser_path.display()))?;

    if !png_path.is_file() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Browser tidak menghasilkan file PNG (exit={:?}): {}",
            output.status.code(),
            stderr.chars().take(300).collect::<String>()
        ));
    }

    let png_bytes = read_validated_png(&png_path)?;
    Ok(ScreenshotCapture {
        png_bytes,
        captured_url: parsed.to_string(),
        timestamp_wib: current_wib_timestamp(),
        browser_path,
    })
}

fn read_validated_png(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Gagal membaca PNG hasil tangkapan: {e}"))?;
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < PNG_SIG.len() || &bytes[..PNG_SIG.len()] != PNG_SIG {
        return Err("File screenshot bukan PNG yang valid".to_string());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_ip_and_sensitive_path_before_launch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cfg = OsintConfig::default();
        let ss = ScreenshotConfig::default();

        let private_err = rt
            .block_on(capture_url_screenshot("http://127.0.0.1:8080/", &cfg, &ss))
            .unwrap_err();
        assert!(!private_err.is_empty());

        let r4_err = rt
            .block_on(capture_url_screenshot("https://example.com/.env", &cfg, &ss))
            .unwrap_err();
        assert!(r4_err.contains("R4") || r4_err.contains("blocked"));
    }

    #[test]
    fn resolves_mock_http_base_or_fallback_url() {
        let mock_cfg = OsintConfig::with_mock_endpoints(None, None, Some("http://127.0.0.1:5000/target".to_string()));
        assert_eq!(
            resolve_browser_target_url("slot303.example", "https://slot303.example/play", &mock_cfg),
            "http://127.0.0.1:5000/target/slot303.example/"
        );

        let real_cfg = OsintConfig::default();
        assert_eq!(
            resolve_browser_target_url("slot303.example", "slot303.example", &real_cfg),
            "https://slot303.example/"
        );
    }
}
