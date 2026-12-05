use std::path::Path;

use serde::Serialize;
use serde_json::Value;

pub mod classifier;
pub mod csv_ingest;
pub mod filter;
pub mod live_inspect;
pub mod models;
pub mod netra_ai;
pub mod normalize;
pub mod osint;
pub mod safety;
pub mod screenshot;
pub mod server;
pub mod smart_finder;
pub mod template;

pub const MASTER_TEMPLATE_JSON: &str =
    include_str!("../assets/master-submission-template.json");
pub const ITEM_CODES_JSON: &str =
    include_str!("../assets/item-codes.json");

pub const DEFAULT_CSV_PATH: &str = r"c:\Users\acer\Downloads\audit-data-rifsan.csv";

pub fn resolve_audit_data_dir() -> Option<std::path::PathBuf> {
    if let Ok(raw) = std::env::var("H303_AUDIT_DATA_DIR") {
        let p = std::path::PathBuf::from(raw.trim());
        if p.is_dir() {
            return Some(p);
        }
    }
    let candidates = [
        std::path::PathBuf::from("../Audit_Semua_Data"),
        std::path::PathBuf::from(r"c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data"),
    ];
    candidates.into_iter().find(|p| p.is_dir())
}

pub fn resolve_default_csv_path() -> std::path::PathBuf {
    for var in ["H303_DEFAULT_CSV_PATH", "DEFAULT_AUDIT_CSV"] {
        if let Ok(raw) = std::env::var(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return std::path::PathBuf::from(trimmed);
            }
        }
    }
    if let Some(dir) = resolve_audit_data_dir() {
        let unified = dir
            .join("gabungan_data_mentah")
            .join("gabungan_data_mentah_terkurasi.csv");
        if unified.is_file() {
            return unified;
        }
    }
    std::path::PathBuf::from(DEFAULT_CSV_PATH)
}

pub const REQUIRED_TOP_LEVEL_KEYS: [&str; 4] = [
    "_schema_info",
    "internal_tracking",
    "claims_json",
    "dossier_data",
];

pub const REQUIRED_DOSSIER_SECTIONS: [&str; 10] = [
    "sampul",
    "bukti_aktif",
    "elemen_judol",
    "klaster_operator",
    "instrumen_pembayaran",
    "iklan_dan_pelacak",
    "klaim_legal",
    "akses_lebih_dalam_dan_info_sensitif",
    "tindakan_dan_status_down",
    "penutup",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub status: &'static str,
    pub milestone: &'static str,
    pub default_csv_path: &'static str,
    pub default_csv_exists: bool,
    pub template_valid: bool,
    pub item_codes_count: usize,
}

pub fn validate_master_template() -> Result<Value, String> {
    let val: Value = serde_json::from_str(MASTER_TEMPLATE_JSON)
        .map_err(|e| format!("Invalid master-submission-template.json: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "master-submission-template.json root must be a JSON object".to_string())?;

    for key in REQUIRED_TOP_LEVEL_KEYS {
        if !obj.contains_key(key) {
            return Err(format!("Missing required top-level key: {key}"));
        }
    }

    let dossier = obj
        .get("dossier_data")
        .and_then(Value::as_object)
        .ok_or_else(|| "dossier_data must be a JSON object".to_string())?;
    for section in REQUIRED_DOSSIER_SECTIONS {
        if !dossier.contains_key(section) {
            return Err(format!("Missing required dossier_data section: {section}"));
        }
    }

    Ok(val)
}

pub fn parse_item_codes_count() -> Result<usize, String> {
    let val: Value = serde_json::from_str(ITEM_CODES_JSON)
        .map_err(|e| format!("Invalid item-codes.json: {e}"))?;
    let items = val
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "item-codes.json missing 'items' array".to_string())?;
    Ok(items.len())
}

pub fn health_status() -> AppInfo {
    let template_valid = validate_master_template().is_ok();
    let item_codes_count = parse_item_codes_count().unwrap_or(0);
    let status = if template_valid && item_codes_count > 0 {
        "ok"
    } else {
        "degraded"
    };

    AppInfo {
        name: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        status,
        milestone: "M3-complete",
        default_csv_path: DEFAULT_CSV_PATH,
        default_csv_exists: Path::new(DEFAULT_CSV_PATH).is_file(),
        template_valid,
        item_codes_count,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn embedded_master_template_parses_and_preserves_required_keys() {
        let val = validate_master_template().expect("master-submission-template.json must validate");
        let obj = val.as_object().expect("root must be object");
        assert_eq!(obj.len(), 4);
        for key in REQUIRED_TOP_LEVEL_KEYS {
            assert!(obj.contains_key(key), "missing top-level key {key}");
        }
        let dossier = obj["dossier_data"]
            .as_object()
            .expect("dossier_data must be object");
        assert_eq!(dossier.len(), 10);
        for section in REQUIRED_DOSSIER_SECTIONS {
            assert!(dossier.contains_key(section), "missing dossier section {section}");
        }
        assert_eq!(val["_schema_info"]["handbook_version"], "1.0");
        assert_eq!(val["claims_json"]["category_claim"], "judol");
    }

    #[test]
    fn embedded_item_codes_parses_and_contains_all_40_entries() {
        let val: Value =
            serde_json::from_str(ITEM_CODES_JSON).expect("item-codes.json must parse as JSON");
        assert_eq!(val["handbook_version"], "1.0");

        let allowed = val["rules_summary"]["allowed_categories"]
            .as_array()
            .expect("allowed_categories must be an array");
        assert_eq!(allowed.len(), 4);

        let items = val["items"].as_array().expect("items must be an array");
        assert_eq!(items.len(), 40);

        let mut seen_codes = HashSet::new();
        for item in items {
            let code = item["item_code"].as_str().unwrap_or("");
            assert!(!code.is_empty());
            assert!(seen_codes.insert(code.to_string()), "duplicate item_code: {code}");
            assert!(!item["group"].as_str().unwrap_or("").is_empty());
            assert!(!item["class"].as_str().unwrap_or("").is_empty());
            assert!(!item["criteria"].as_str().unwrap_or("").is_empty());
            assert!(item["points"].as_u64().is_some());
        }
    }

    #[test]
    fn health_status_reports_ok() {
        let info = health_status();
        assert_eq!(info.name, "hackathon-303-app");
        assert_eq!(info.status, "ok");
        assert!(info.template_valid);
        assert_eq!(info.item_codes_count, 40);
    }
}
