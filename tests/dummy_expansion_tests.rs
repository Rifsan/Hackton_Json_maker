use std::collections::BTreeSet;
use hackathon_303_app::{
    csv_ingest::parse_csv_bytes,
    filter::filter_rows,
    models::{FilterOptions, ItemCodeCatalog},
    template::build_submission_with_timestamp,
    MASTER_TEMPLATE_JSON,
};
use serde_json::Value;

fn paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    if let Some(object) = value.as_object() {
        for (key, value) in object {
            let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
            out.insert(path.clone());
            paths(value, &path, out);
        }
    }
}

#[test]
fn expanded_categories_preserve_full_template_and_direct_only() {
    let template: Value = serde_json::from_str(MASTER_TEMPLATE_JSON).unwrap();
    let mut expected = BTreeSet::new();
    paths(&template, "", &mut expected);
    let catalog = ItemCodeCatalog::from_embedded().unwrap();
    for direct_only in [false, true] {
        for (category, claim) in [
            ("judol", "judol"),
            ("pinjol ilegal", "ilegal_lain"),
            ("pinjol mencurigakan", "ilegal_lain"),
            ("phishing", "penipuan"),
            ("penipuan", "penipuan"),
            ("hadiah scam", "penipuan"),
            ("investasi mencurigakan", "penipuan"),
        ] {
            let csv = format!("link,kategori_asal,alasan\nhttps://dummy-audit.com/,{category},Bukti dummy lokal\n");
            let parsed = parse_csv_bytes(csv.as_bytes(), Some("dummy.csv")).unwrap();
            let filtered = filter_rows(&parsed.rows, &FilterOptions { direct_only, ..FilterOptions::default() });
            assert_eq!(filtered.records.len(), 1, "{category}, direct_only={direct_only}");
            let submission = build_submission_with_timestamp(&filtered.records[0], Some("2026-12-05T12:00:00+07:00"));
            assert_eq!(submission.claims_json.category_claim, claim);
            assert!(catalog.is_allowed_category(claim));
            let json = serde_json::to_value(&submission).unwrap();
            let mut actual = BTreeSet::new();
            paths(&json, "", &mut actual);
            assert_eq!(actual, expected, "Template changed: {category}");
            assert!(json["claims_json"]["found_at"].is_null());
            assert!(json["dossier_data"]["bukti_aktif"]["http_status"].is_null());
            assert_eq!(json["dossier_data"]["akses_lebih_dalam_dan_info_sensitif"]["deep_write"]["terbukti"], false);
            assert!(submission.dossier_data.sampul.ringkasan.contains(category));
        }
    }
}

#[test]
fn explicit_benign_category_is_not_overridden() {
    let csv = b"link,kategori_asal,alasan\nhttps://dummy-normal.com/,situs normal / resmi (benign),Artikel phishing dan slot\n";
    let parsed = parse_csv_bytes(csv, Some("benign.csv")).unwrap();
    let result = filter_rows(&parsed.rows, &FilterOptions::default());
    assert!(result.records.is_empty());
    assert_eq!(result.counts.excluded_total, 1);
}
