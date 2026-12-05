use std::collections::{BTreeSet, HashSet};
use std::io::Read;

use serde_json::Value;

use hackathon_303_app::csv_ingest::{CsvIngestError, load_default_csv, parse_csv_bytes};
use hackathon_303_app::filter::filter_rows;
use hackathon_303_app::models::{
    CsvSchemaMode, FilterOptions, IntentBucket, ItemCodeCatalog, MasterSubmission, RawCsvRow,
    SecurityTier, SelectionSpec,
};
use hackathon_303_app::normalize::{NormalizeError, normalize_rows, normalize_seed_domain};
use hackathon_303_app::template::{
    ExportItem, ExportLayout, TemplateError, build_submission_with_timestamp, export_to_directory,
    export_to_zip_bytes, provisional_tier_from_csv, resolve_selection_bounds,
    resolve_selection_bounds_clamped, select_records, select_records_clamped, validate_submission,
};
use hackathon_303_app::{DEFAULT_CSV_PATH, MASTER_TEMPLATE_JSON};

fn collect_json_paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    if let Some(obj) = value.as_object() {
        for (k, v) in obj {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            out.insert(path.clone());
            collect_json_paths(v, &path, out);
        }
    }
}

#[test]
fn m1_01_load_default_rifsan_csv() {
    if !std::path::Path::new(DEFAULT_CSV_PATH).is_file() {
        return;
    }
    let ingested = load_default_csv().expect("default Rifsan CSV must load cleanly");
    assert_eq!(ingested.summary.total_rows, 2626);
    assert_eq!(ingested.summary.empty_link_rows, 2);
    assert_eq!(ingested.summary.quarantined_empty_link, 2);
    assert_eq!(ingested.summary.schema_mode, CsvSchemaMode::RifsanFull);
    assert_eq!(ingested.summary.detected_headers.len(), 9);
}

#[test]
fn m1_02_csv_ingest_edge_cases_and_errors() {
    // BOM + LF + quoted commas/quotes + column aliases
    let mut bom_lf = Vec::from(b"\xEF\xBB\xBF".as_slice());
    bom_lf.extend_from_slice(
        b"URL,Kategori,Alasan\n\
        https://quoted-slot.com/,\"Judi Online (Judol)\",\"Bukti \"\"slot gacor\"\", QRIS\"\n",
    );
    let parsed = parse_csv_bytes(&bom_lf, Some("bom_lf.csv")).unwrap();
    assert_eq!(parsed.summary.total_rows, 1);
    assert_eq!(parsed.summary.schema_mode, CsvSchemaMode::FlexibleAlias);
    assert_eq!(parsed.rows[0].alasan, "Bukti \"slot gacor\", QRIS");

    // CRLF
    let crlf = b"link,kategori_asal\r\nhttps://crlf303.com/,judol\r\n";
    let parsed_crlf = parse_csv_bytes(crlf, Some("crlf.csv")).unwrap();
    assert_eq!(parsed_crlf.summary.total_rows, 1);
    assert_eq!(parsed_crlf.rows[0].link, "https://crlf303.com/");

    // Header-only 0-row CSV succeeds cleanly with total_rows == 0
    let hdr_only = b"link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal\n";
    let parsed_hdr = parse_csv_bytes(hdr_only, Some("header_only.csv")).unwrap();
    assert_eq!(parsed_hdr.summary.total_rows, 0);
    assert!(parsed_hdr.rows.is_empty());

    // Error variants
    assert!(matches!(
        parse_csv_bytes(b"", None),
        Err(CsvIngestError::EmptyInput)
    ));
    assert!(matches!(
        parse_csv_bytes(&[0xff, 0xfe, 0x80, 0x81, 0x0a], None),
        Err(CsvIngestError::InvalidUtf8(_))
    ));
    assert!(matches!(
        parse_csv_bytes(b"col_alpha,col_beta\na,b\n", None),
        Err(CsvIngestError::MissingLinkColumn)
    ));
    assert!(matches!(
        parse_csv_bytes(b"link,kategori_asal\nhttps://a.com/,judol,extra\n", None),
        Err(CsvIngestError::CsvParse(_))
    ));
}

#[test]
fn m1_03_and_m1_08_filter_and_psl_counts_on_rifsan_csv() {
    if !std::path::Path::new(DEFAULT_CSV_PATH).is_file() {
        return;
    }
    let ingested = load_default_csv().unwrap();
    let default_res = filter_rows(&ingested.rows, &FilterOptions::default());

    assert_eq!(default_res.counts.total_input, 2626);
    assert_eq!(default_res.counts.judol_direct_total, 725);
    assert_eq!(default_res.counts.judol_potential_total, 921);
    assert_eq!(default_res.counts.excluded_total, 980);
    assert_eq!(default_res.counts.missing_link_quarantined, 2);
    assert_eq!(default_res.quarantined.len(), 2);
    assert_eq!(default_res.counts.synthetic_excluded, 25);
    assert_eq!(default_res.records.len(), 1619);
    assert_eq!(default_res.counts.selected_total, 1619);

    // Ensure quarantined brand:apikuda / brand:toto15 never leak into exportable records
    for rec in &default_res.records {
        assert!(!rec.record.seed_domain.is_empty());
        assert!(rec.record.is_valid_seed_domain);
        assert!(!rec.record.is_synthetic_tld);
    }

    // Verify exact 1,574 unique PSL eTLD+1 domains across the 1,619 clean rows
    let unique_etlds: HashSet<&str> = default_res
        .records
        .iter()
        .filter_map(|r| r.record.etld_plus_one.as_deref())
        .collect();
    assert_eq!(unique_etlds.len(), 1574);

    // Verify win888b.com (11) and thangto.one (5) sibling clusters and stake.ac non-defacement
    let win888b_count = default_res
        .records
        .iter()
        .filter(|r| r.record.etld_plus_one.as_deref() == Some("win888b.com"))
        .count();
    assert_eq!(win888b_count, 11);

    let thangto_count = default_res
        .records
        .iter()
        .filter(|r| r.record.etld_plus_one.as_deref() == Some("thangto.one"))
        .count();
    assert_eq!(thangto_count, 5);

    if let Some(stake_rec) = default_res
        .records
        .iter()
        .find(|r| r.record.seed_domain == "stake.ac")
    {
        assert!(!stake_rec.record.is_defacement_suspect);
    }

    // Include synthetic (.test / .example) -> 1,644 valid URLs
    let synth_res = filter_rows(
        &ingested.rows,
        &FilterOptions {
            include_synthetic: true,
            ..FilterOptions::default()
        },
    );
    assert_eq!(synth_res.records.len(), 1644);

    // Direct-only -> 700 clean non-synthetic
    let direct_res = filter_rows(
        &ingested.rows,
        &FilterOptions {
            direct_only: true,
            include_potential: true, // direct_only must win
            ..FilterOptions::default()
        },
    );
    assert_eq!(direct_res.records.len(), 700);
}

#[test]
fn m1_04_toggle_matrix_and_dedup_and_onion_exclusion() {
    let csv = b"link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal,alasan\n\
        https://direct1.com/,direct1.com,Mudah,Prioritas cek akhir,Judi Online (Judol),Direct\n\
        https://potential1.com/,potential1.com,Sedang,Perlu uji buka,Tercantum di daftar publik,Potential\n\
        https://tight-cf.example/lobby,tight-cf.example,Mudah,Prioritas cek akhir,Judi Online (Judol),Synthetic\n\
        http://darkmarket777.onion/market,darkmarket777.onion,Susah,Tahan,Judi Online (Judol),Onion even if labeled judol\n\
        ,brand:apikuda,Susah,Tahan,Merek tanpa domain,Empty link\n\
        https://dup-target303.com/a,dup-target303.com,Sedang,Perlu uji buka,Judi Online (Judol),First\n\
        https://dup-target303.com/a,dup-target303.com,Sedang,Perlu uji buka,Judi Online (Judol),Duplicate\n";
    let ingested = parse_csv_bytes(csv, Some("matrix.csv")).unwrap();

    // direct_only=true wins over include_potential=true, include_synthetic=true still excludes .onion
    let res1 = filter_rows(
        &ingested.rows,
        &FilterOptions {
            direct_only: true,
            include_potential: true,
            include_synthetic: true,
            ..FilterOptions::default()
        },
    );
    let domains1: Vec<&str> = res1
        .records
        .iter()
        .map(|r| r.record.seed_domain.as_str())
        .collect();
    assert_eq!(
        domains1,
        vec!["direct1.com", "tight-cf.example", "dup-target303.com"]
    );
    assert_eq!(res1.quarantined.len(), 1);
    assert_eq!(res1.counts.duplicate_excluded, 1);
    assert_eq!(res1.counts.invalid_rejected, 1); // .onion

    // include_potential=false restricts to direct_only
    let res2 = filter_rows(
        &ingested.rows,
        &FilterOptions {
            direct_only: false,
            include_potential: false,
            include_synthetic: false,
            ..FilterOptions::default()
        },
    );
    let domains2: Vec<&str> = res2
        .records
        .iter()
        .map(|r| r.record.seed_domain.as_str())
        .collect();
    assert_eq!(domains2, vec!["direct1.com", "dup-target303.com"]);
}

#[test]
fn m1_05_fallback_keyword_detector_no_false_positives_and_never_overrides_category() {
    let rows = vec![
        RawCsvRow {
            row_number: 1,
            link: "https://slotgacor88.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 2,
            link: "https://better-alphabet.org/beta".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "airport beta info".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 3,
            link: "https://casino-gallery.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "Pornografi (NSFW)".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "explicit NSFW".into(),
            prioritas_tindak_lanjut: "".into(),
        },
    ];

    let res = filter_rows(&rows, &FilterOptions::default());
    assert_eq!(res.records.len(), 1);
    assert_eq!(res.records[0].record.seed_domain, "slotgacor88.com");
    assert_eq!(res.records[0].intent_bucket, IntentBucket::JudolDirect);
    assert_eq!(res.counts.excluded_total, 2);
}

#[test]
fn m1_06_and_m1_07_and_m1_08_normalization_and_psl_and_flags() {
    let n1 = normalize_seed_domain("https://WWW.GacorMaxwin88.COM:8443/slot/rtp?ref=promo#top")
        .unwrap();
    assert_eq!(n1.seed_domain, "gacormaxwin88.com");
    assert_eq!(
        n1.observed_url,
        "https://WWW.GacorMaxwin88.COM:8443/slot/rtp?ref=promo#top"
    );

    let n2 = normalize_seed_domain("https://user:pass@trailing-dot303.com./slot").unwrap();
    assert_eq!(n2.seed_domain, "trailing-dot303.com");

    assert_eq!(
        normalize_seed_domain("https://www2.site303.com/")
            .unwrap()
            .seed_domain,
        "www2.site303.com"
    );
    assert_eq!(
        normalize_seed_domain("https://mywww.com/")
            .unwrap()
            .seed_domain,
        "mywww.com"
    );

    // Rejections
    assert_eq!(normalize_seed_domain(""), Err(NormalizeError::EmptyLink));
    assert_eq!(
        normalize_seed_domain("192.168.1.50:8080"),
        Err(NormalizeError::IpLiteralRejected)
    );
    assert_eq!(
        normalize_seed_domain("https://127.0.0.1/callback"),
        Err(NormalizeError::IpLiteralRejected)
    );
    assert_eq!(
        normalize_seed_domain("http://[::1]:8080/admin"),
        Err(NormalizeError::IpLiteralRejected)
    );
    assert_eq!(
        normalize_seed_domain("http://localhost:3030/test"),
        Err(NormalizeError::LocalhostRejected)
    );
    assert_eq!(
        normalize_seed_domain("https://sub.localhost/test"),
        Err(NormalizeError::LocalhostRejected)
    );
    assert_eq!(
        normalize_seed_domain("http://darkmarket777.onion/market"),
        Err(NormalizeError::OnionRejected)
    );
    assert!(matches!(
        normalize_seed_domain(&format!("https://{}.com/", "x".repeat(295))),
        Err(NormalizeError::UrlTooLong { .. })
    ));
    assert!(matches!(
        normalize_seed_domain("ftp://foo.com"),
        Err(NormalizeError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        normalize_seed_domain("https://nodot/"),
        Err(NormalizeError::InvalidDomainLabel(_))
    ));

    // PSL multi-label & defacement & synthetic safety_flags
    let rows = vec![
        RawCsvRow {
            row_number: 1,
            link: "https://sisipan.univ.ac.id/uploads/slot.html".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "Susah".into(),
            status_audit: "Tahan".into(),
            kategori_asal: "Perlu cek halaman spesifik".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 2,
            link: "https://stake.ac/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "Sedang".into(),
            status_audit: "Perlu uji buka".into(),
            kategori_asal: "Judi Online (Judol)".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 3,
            link: "https://slot-demo-99.test/promo".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "Sedang".into(),
            status_audit: "Perlu uji buka".into(),
            kategori_asal: "Judi Online (Judol)".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
    ];
    let norm = normalize_rows(&rows);
    assert!(norm[0].is_defacement_suspect);
    assert!(norm[0].safety_flags.contains(&"defacement_suspect".to_string()));
    assert!(!norm[1].is_defacement_suspect);
    assert!(norm[2].is_synthetic_tld);
    assert!(norm[2].safety_flags.contains(&"synthetic_tld".to_string()));
}

#[test]
fn m1_09_template_parity_152_paths_legacy_deserialization_and_r4_validation() {
    let tpl_val: Value = serde_json::from_str(MASTER_TEMPLATE_JSON).unwrap();
    let default_val = serde_json::to_value(MasterSubmission::default()).unwrap();
    assert_eq!(default_val, tpl_val);

    let mut tpl_paths = BTreeSet::new();
    let mut gen_paths = BTreeSet::new();
    collect_json_paths(&tpl_val, "", &mut tpl_paths);
    collect_json_paths(&default_val, "", &mut gen_paths);
    assert_eq!(tpl_paths.len(), 152);
    assert_eq!(gen_paths, tpl_paths);

    // Deserialize legacy submission missing `_schema_info` and having string `indeks_google_count`
    let legacy_sample = serde_json::json!({
        "internal_tracking": {
            "id": "SETOR-002",
            "nama_situs": "Online Toto 4 Toto Macau",
            "observed_url": "https://www.totomacaupools.com/",
            "status_internal": "ready_for_live_dossier",
            "assigned_to": "tim_pendataan",
            "created_at": "2026-12-04T22:45:00+08:00",
            "updated_at": "2026-12-04T22:45:00+08:00"
        },
        "claims_json": {
            "submission_id": "SUB-000002",
            "team": "TIM_TEST",
            "seed_domain": "totomacaupools.com",
            "category_claim": "judol",
            "found_at": null,
            "claims": [{"item_code": "EVID_BASIC", "evidence_page": 1}],
            "cluster_claim": [],
            "tools_used": ["csv_audit_import"],
            "ai_used": [],
            "contact": "ketua@example.com"
        },
        "dossier_data": {
            "klaster_operator": {
                "anggota": [
                    {"domain": "m.totomacaupools.com", "catatan": "Subdomain"}
                ]
            },
            "tindakan_dan_status_down": {
                "status_efek_baseline": {
                    "indeks_google_count": "Terkonfirmasi aktif di indeks search_web"
                }
            }
        }
    });
    let parsed_legacy: MasterSubmission =
        serde_json::from_value(legacy_sample).expect("legacy sample must deserialize cleanly");
    assert_eq!(parsed_legacy._schema_info.handbook_version, "1.0");
    let reserialized = serde_json::to_value(&parsed_legacy).unwrap();
    let mut legacy_out_paths = BTreeSet::new();
    collect_json_paths(&reserialized, "", &mut legacy_out_paths);
    assert_eq!(legacy_out_paths, tpl_paths);

    let catalog = ItemCodeCatalog::from_embedded().unwrap();
    assert_eq!(catalog.items.len(), 40);
    let groups: HashSet<&str> = catalog.items.iter().map(|i| i.group.as_str()).collect();
    assert_eq!(groups.len(), 5);
    assert!(catalog.is_allowed_category("judol"));
    assert!(!catalog.is_allowed_category("malware"));

    // Validation catches R4 violation, unknown item_code, stale found_at, self-cluster
    let mut bad = parsed_legacy.clone();
    bad.dossier_data
        .akses_lebih_dalam_dan_info_sensitif
        .deep_write
        .terbukti = true;
    bad.claims_json.category_claim = "malware".to_string();
    bad.claims_json.cluster_claim = vec!["totomacaupools.com".to_string()];
    bad.claims_json.found_at = Some("2026-12-01T00:00:00+07:00".to_string());
    bad.dossier_data.sampul.waktu_submit = Some("2026-12-04T12:00:00+07:00".to_string());
    bad.claims_json.claims[0].item_code = "FAKE_CODE_99".to_string();

    let warnings = validate_submission(&bad, &catalog);
    assert_eq!(warnings.len(), 5);
}

#[test]
fn m1_10_selection_bounds_and_zip_and_directory_export() {
    let rows: Vec<RawCsvRow> = (1..=250)
        .map(|i| RawCsvRow {
            row_number: i,
            link: format!("https://site{i:03}.com/"),
            bentuk_catat: format!("Site {i:03}"),
            tingkat_verifikasi: match i % 3 {
                0 => "Mudah",
                1 => "Sedang",
                _ => "Susah",
            }
            .to_string(),
            status_audit: "Perlu uji buka".to_string(),
            kategori_asal: "Judi Online (Judol)".to_string(),
            sumber_data: "test".to_string(),
            overlap_antrean_iqbal: "tidak".to_string(),
            alasan: "Slot".to_string(),
            prioritas_tindak_lanjut: "Uji".to_string(),
        })
        .collect();

    let filtered = filter_rows(&rows, &FilterOptions::default());
    assert_eq!(filtered.records.len(), 250);

    // Selection bounds
    assert_eq!(
        select_records(&filtered.records, &SelectionSpec::All)
            .unwrap()
            .len(),
        250
    );
    assert_eq!(
        select_records(&filtered.records, &SelectionSpec::Count(10))
            .unwrap()
            .len(),
        10
    );
    let range_slice = select_records(
        &filtered.records,
        &SelectionSpec::Range {
            start: 10,
            end: 200,
        },
    )
    .unwrap();
    assert_eq!(range_slice.len(), 191);
    assert_eq!(range_slice.first().unwrap().index, 10);
    assert_eq!(range_slice.last().unwrap().index, 200);

    assert!(matches!(
        resolve_selection_bounds(&SelectionSpec::Count(0), 250),
        Err(TemplateError::InvalidCount { .. })
    ));
    assert!(matches!(
        resolve_selection_bounds(&SelectionSpec::Range { start: 0, end: 10 }, 250),
        Err(TemplateError::InvalidRange { .. })
    ));
    assert!(matches!(
        resolve_selection_bounds(
            &SelectionSpec::Range {
                start: 200,
                end: 10
            },
            250
        ),
        Err(TemplateError::InvalidRange { .. })
    ));
    assert_eq!(
        resolve_selection_bounds_clamped(&SelectionSpec::Count(99999), 250).unwrap(),
        0..250
    );
    assert_eq!(
        select_records_clamped(
            &filtered.records,
            &SelectionSpec::Range {
                start: 5000,
                end: 5010
            }
        )
        .unwrap()
        .len(),
        0
    );

    // Build submissions for first 12 records and export to ZIP (Flat & PerTier) + Directory
    let slice = select_records(&filtered.records, &SelectionSpec::Count(12)).unwrap();
    let built: Vec<(usize, MasterSubmission, SecurityTier)> = slice
        .iter()
        .map(|rec| {
            let sub = build_submission_with_timestamp(rec, Some("2026-12-04T21:00:00+07:00"));
            let tier = provisional_tier_from_csv(&rec.record.raw, &rec.record);
            (rec.index, sub, tier)
        })
        .collect();
    let export_items: Vec<ExportItem<'_>> = built
        .iter()
        .map(|(idx, sub, tier)| ExportItem {
            index: *idx,
            submission: sub,
            tier: *tier,
        })
        .collect();

    let zip_flat = export_to_zip_bytes(&export_items, ExportLayout::Flat, None).unwrap();
    let mut arch_flat = zip::ZipArchive::new(std::io::Cursor::new(zip_flat)).unwrap();
    assert_eq!(arch_flat.len(), 12);
    let mut first_json = String::new();
    arch_flat
        .by_index(0)
        .unwrap()
        .read_to_string(&mut first_json)
        .unwrap();
    let parsed_first: MasterSubmission = serde_json::from_str(&first_json).unwrap();
    assert_eq!(parsed_first.claims_json.seed_domain, "site001.com");

    let zip_tier = export_to_zip_bytes(&export_items, ExportLayout::PerTier, None).unwrap();
    let mut arch_tier = zip::ZipArchive::new(std::io::Cursor::new(zip_tier)).unwrap();
    assert_eq!(arch_tier.len(), 12);
    let tier_names: Vec<String> = (0..arch_tier.len())
        .map(|i| arch_tier.by_index(i).unwrap().name().unwrap().to_string())
        .collect();
    assert!(tier_names.iter().any(|n| n.starts_with("keamanan_ketat/")));
    assert!(tier_names.iter().any(|n| n.starts_with("keamanan_sedang/")));
    assert!(tier_names.iter().any(|n| n.starts_with("keamanan_lemah/")));

    // Directory export
    let temp_dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("h303_m1_export_{}", std::process::id()));
    let written =
        export_to_directory(&export_items, &temp_dir, ExportLayout::PerTier, None).unwrap();
    assert_eq!(written.len(), 12);
    for p in &written {
        assert!(p.is_file());
    }
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn m1_11_challenger_and_reviewer_regression_fixes() {
    // 1. Negative custom categories vs positive custom/direct categories
    let rows = vec![
        RawCsvRow {
            row_number: 1,
            link: "https://clean-news.example.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "Non-Judol".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 2,
            link: "https://clean-blog.example.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "Bukan Judi Online".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 3,
            link: "https://custom-suspect.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "Suspect Judol".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        // 2. Empty kategori_asal false positives vs true positives
        RawCsvRow {
            row_number: 4,
            link: "https://example.com/timeslot-booking".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 5,
            link: "https://docs.example.org/time-slots".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 6,
            link: "https://alphabet1.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 7,
            link: "https://alphabet123.org/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 8,
            link: "https://airport.com/404".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 9,
            link: "https://188bet.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 10,
            link: "https://bet365.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 11,
            link: "https://judol-win88.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 12,
            link: "https://win888slot.com/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
        RawCsvRow {
            row_number: 13,
            link: "https://toto88.net/".into(),
            bentuk_catat: "".into(),
            tingkat_verifikasi: "".into(),
            status_audit: "".into(),
            kategori_asal: "".into(),
            sumber_data: "".into(),
            overlap_antrean_iqbal: "".into(),
            alasan: "".into(),
            prioritas_tindak_lanjut: "".into(),
        },
    ];

    let filtered = filter_rows(&rows, &FilterOptions::default());
    let domains: Vec<&str> = filtered
        .records
        .iter()
        .map(|r| r.record.seed_domain.as_str())
        .collect();
    assert_eq!(
        domains,
        vec![
            "custom-suspect.com",
            "188bet.com",
            "bet365.com",
            "judol-win88.com",
            "win888slot.com",
            "toto88.net"
        ]
    );
    assert_eq!(filtered.counts.excluded_total, 7);

    // 3. Scheme-less URL with :// in query/path
    let redirect = normalize_seed_domain("foo.com/redirect?next=http://bar.com").unwrap();
    assert_eq!(redirect.seed_domain, "foo.com");
    assert_eq!(redirect.observed_url, "foo.com/redirect?next=http://bar.com");
    assert_eq!(
        normalize_seed_domain("ftp://foo.com"),
        Err(NormalizeError::UnsupportedScheme("ftp".to_string()))
    );

    // 4. *.localhost.localdomain rejection & double trailing dot rejection
    assert_eq!(
        normalize_seed_domain("http://sub.localhost.localdomain/"),
        Err(NormalizeError::LocalhostRejected)
    );
    assert!(matches!(
        normalize_seed_domain("https://example.com../"),
        Err(NormalizeError::InvalidDomainLabel(_))
    ));

    // 5. Future found_at and invalid waktu_submit warnings
    let catalog = ItemCodeCatalog::from_embedded().unwrap();
    let mut sub = build_submission_with_timestamp(&filtered.records[0], Some("2026-12-04T20:00:00+07:00"));
    sub.claims_json.found_at = Some("2026-12-06T00:00:00+07:00".to_string());
    sub.dossier_data.sampul.waktu_submit = Some("2026-12-04T00:00:00+07:00".to_string());
    let w1 = validate_submission(&sub, &catalog);
    assert!(w1.iter().any(|w| w.contains("in the future")));

    sub.claims_json.found_at = None;
    sub.dossier_data.sampul.waktu_submit = Some("invalid-ts".to_string());
    let w2 = validate_submission(&sub, &catalog);
    assert!(w2.iter().any(|w| w.contains("waktu_submit")));
}
