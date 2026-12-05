use std::collections::HashSet;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::models::{
    FilteredRecord, IntentBucket, ItemCodeCatalog, KlasterAnggota, MasterSubmission,
    NormalizedRecord, RawCsvRow, SecurityTier, SelectionSpec,
};
use crate::normalize::is_valid_seed_domain_str;

#[derive(Debug, Error)]
pub enum TemplateError {
    #[error("No records available to select")]
    EmptySelectionSet,
    #[error("Invalid selection count {count} (must be between 1 and {total})")]
    InvalidCount { count: usize, total: usize },
    #[error(
        "Invalid 1-based inclusive range {start}..={end} for {total} records (must satisfy 1 <= start <= end <= {total})"
    )]
    InvalidRange {
        start: usize,
        end: usize,
        total: usize,
    },
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("Filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportLayout {
    Flat,
    PerTier,
}

#[derive(Debug, Clone, Copy)]
pub struct ExportItem<'a> {
    pub index: usize,
    pub submission: &'a MasterSubmission,
    pub tier: SecurityTier,
}

pub fn current_wib_timestamp() -> String {
    let wib = FixedOffset::east_opt(7 * 3600).expect("UTC+07:00 offset must be valid");
    Utc::now()
        .with_timezone(&wib)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

pub fn resolve_selection_bounds(
    spec: &SelectionSpec,
    total: usize,
) -> Result<std::ops::Range<usize>, TemplateError> {
    if total == 0 {
        return Err(TemplateError::EmptySelectionSet);
    }
    match *spec {
        SelectionSpec::All => Ok(0..total),
        SelectionSpec::Count(count) => {
            if count == 0 || count > total {
                return Err(TemplateError::InvalidCount { count, total });
            }
            Ok(0..count)
        }
        SelectionSpec::Range { start, end } => {
            if start < 1 || start > end || end > total {
                return Err(TemplateError::InvalidRange { start, end, total });
            }
            Ok((start - 1)..end)
        }
    }
}

pub fn resolve_selection_bounds_clamped(
    spec: &SelectionSpec,
    total: usize,
) -> Result<std::ops::Range<usize>, TemplateError> {
    match *spec {
        SelectionSpec::All => Ok(0..total),
        SelectionSpec::Count(count) => {
            if count == 0 {
                return Err(TemplateError::InvalidCount { count, total });
            }
            Ok(0..count.min(total))
        }
        SelectionSpec::Range { start, end } => {
            if start < 1 || start > end {
                return Err(TemplateError::InvalidRange { start, end, total });
            }
            if total == 0 || start > total {
                return Ok(0..0);
            }
            Ok((start - 1)..end.min(total))
        }
    }
}

pub fn select_records<'a, T>(
    items: &'a [T],
    spec: &SelectionSpec,
) -> Result<&'a [T], TemplateError> {
    let range = resolve_selection_bounds(spec, items.len())?;
    Ok(&items[range])
}

pub fn select_records_clamped<'a, T>(
    items: &'a [T],
    spec: &SelectionSpec,
) -> Result<&'a [T], TemplateError> {
    let range = resolve_selection_bounds_clamped(spec, items.len())?;
    Ok(&items[range])
}

pub fn build_submission(record: &FilteredRecord) -> MasterSubmission {
    build_submission_with_timestamp(record, None)
}

pub fn build_submission_with_timestamp(
    record: &FilteredRecord,
    timestamp_iso: Option<&str>,
) -> MasterSubmission {
    let ts = timestamp_iso
        .map(ToOwned::to_owned)
        .unwrap_or_else(current_wib_timestamp);

    let mut sub = MasterSubmission::default();
    let norm = &record.record;
    let raw = &norm.raw;

    let site_name = if !raw.bentuk_catat.trim().is_empty() {
        raw.bentuk_catat.trim().to_string()
    } else if !norm.seed_domain.is_empty() {
        norm.seed_domain.clone()
    } else {
        format!("record-{}", record.index)
    };

    sub.internal_tracking.id = format!("H303-{:04}", record.index);
    sub.internal_tracking.nama_situs = site_name;
    sub.internal_tracking.observed_url = norm.observed_url.clone();
    sub.internal_tracking.status_internal = "draft_baru".to_string();
    sub.internal_tracking.created_at = Some(ts.clone());
    sub.internal_tracking.updated_at = Some(ts);

    sub.claims_json.submission_id = format!("SUB-{:04}", record.index);
    sub.claims_json.seed_domain = norm.seed_domain.clone();
    sub.claims_json.category_claim = derive_category_claim(record);
    sub.claims_json.found_at = None;
    sub.claims_json.claims = Vec::new();
    sub.claims_json.cluster_claim = Vec::new();
    sub.claims_json.tools_used = vec!["csv_audit_import".to_string()];
    sub.claims_json.ai_used = Vec::new();

    sub.dossier_data.sampul.waktu_submit = None;
    sub.dossier_data.sampul.klaster_id = norm.etld_plus_one.clone().unwrap_or_default();
    sub.dossier_data.sampul.ringkasan = build_csv_summary(record);

    if let Some(etld) = &norm.etld_plus_one {
        sub.dossier_data.klaster_operator.anggota = norm
            .sibling_subdomains
            .iter()
            .map(|sib| KlasterAnggota::new(sib.clone(), format!("Shared eTLD+1 ({etld})")))
            .collect();
    }

    // Strict R4 non-fabrication invariant
    sub.dossier_data
        .akses_lebih_dalam_dan_info_sensitif
        .deep_write
        .terbukti = false;

    sub.dossier_data.penutup.pekerjaan_belum_dilakukan = vec![
        "Verifikasi HTTP/DNS aktif dan ambil screenshot ber-timestamp sebelum submit."
            .to_string(),
        "Lengkapi claims_json.found_at, claims_json.claims, dan ringkasan AI setelah observasi."
            .to_string(),
    ];

    sub
}

fn derive_category_claim(record: &FilteredRecord) -> String {
    if record.record.is_defacement_suspect {
        return "tidak_yakin".to_string();
    }
    match record.intent_bucket {
        IntentBucket::JudolDirect => "judol".to_string(),
        IntentBucket::Penipuan => "penipuan".to_string(),
        IntentBucket::IlegalLain => "ilegal_lain".to_string(),
        IntentBucket::JudolPotential => {
            if record
                .record
                .raw
                .tingkat_verifikasi
                .trim()
                .eq_ignore_ascii_case("Mudah")
            {
                "judol".to_string()
            } else {
                "tidak_yakin".to_string()
            }
        }
        IntentBucket::Excluded => "tidak_yakin".to_string(),
    }
}

fn build_csv_summary(record: &FilteredRecord) -> String {
    let raw = &record.record.raw;
    let mut parts = Vec::new();
    if !record.record.seed_domain.is_empty() {
        parts.push(format!("Domain: {}", record.record.seed_domain));
    }
    if !record.record.observed_url.is_empty() {
        parts.push(format!("URL teramati: {}", record.record.observed_url));
    }
    if !raw.kategori_asal.trim().is_empty() {
        parts.push(format!("Kategori CSV: {}", raw.kategori_asal.trim()));
    }
    if !raw.tingkat_verifikasi.trim().is_empty() || !raw.status_audit.trim().is_empty() {
        parts.push(format!(
            "Audit CSV: {} / {}",
            raw.tingkat_verifikasi.trim(),
            raw.status_audit.trim()
        ));
    }
    if !raw.alasan.trim().is_empty() {
        parts.push(format!("Catatan: {}", raw.alasan.trim()));
    }
    parts.join(" | ")
}

/// Provisional CSV-only tier helper for M1 export tests; full 3-tier classification lives in M2 `classifier.rs`.
pub fn provisional_tier_from_csv(row: &RawCsvRow, norm: &NormalizedRecord) -> SecurityTier {
    let verif = row.tingkat_verifikasi.trim().to_ascii_lowercase();
    let is_plain_http = norm.observed_url.to_ascii_lowercase().starts_with("http://");
    if is_plain_http || verif == "susah" {
        SecurityTier::KeamananLemah
    } else if verif == "mudah" {
        SecurityTier::KeamananKetat
    } else {
        SecurityTier::KeamananSedang
    }
}

pub fn sanitize_filename_part(input: &str) -> String {
    let cleaned: String = input
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn export_entry_path(item: &ExportItem<'_>, layout: ExportLayout) -> String {
    let raw_domain = if !item.submission.claims_json.seed_domain.trim().is_empty() {
        item.submission.claims_json.seed_domain.as_str()
    } else {
        item.submission.internal_tracking.nama_situs.as_str()
    };
    let safe_domain = sanitize_filename_part(raw_domain);
    let filename = format!("{:04}_{}.json", item.index, safe_domain);
    match layout {
        ExportLayout::Flat => filename,
        ExportLayout::PerTier => format!("{}/{}", item.tier.as_dir_name(), filename),
    }
}

fn ensure_unique_archive_path(candidate: String, used: &mut HashSet<String>) -> String {
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let stem = candidate.strip_suffix(".json").unwrap_or(&candidate);
    let mut dup_idx = 2usize;
    loop {
        let next = format!("{stem}_dup{dup_idx}.json");
        if used.insert(next.clone()) {
            return next;
        }
        dup_idx += 1;
    }
}

pub fn export_to_zip_bytes(
    items: &[ExportItem<'_>],
    layout: ExportLayout,
    tier_filter: Option<SecurityTier>,
) -> Result<Vec<u8>, TemplateError> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut used_paths = HashSet::new();

    for item in items {
        if let Some(filter) = tier_filter
            && item.tier != filter
        {
            continue;
        }
        let path = ensure_unique_archive_path(export_entry_path(item, layout), &mut used_paths);
        let json_bytes = serde_json::to_vec_pretty(item.submission)?;
        writer.start_file(path, options)?;
        writer.write_all(&json_bytes)?;
    }

    let finished = writer.finish()?;
    Ok(finished.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageLayout {
    JsonOnlyFlat,
    JsonOnlyPerTier,
    JsonAndImageFlat,
    JsonAndImagePerTier,
    PerLinkFolder,
    PerLinkFolderPerTier,
    PanitiaBulk,
    PanitiaBulkPerTier,
}

fn domain_only_stem(submission: &MasterSubmission) -> String {
    let raw_domain = if !submission.claims_json.seed_domain.trim().is_empty() {
        submission.claims_json.seed_domain.as_str()
    } else {
        submission.internal_tracking.nama_situs.as_str()
    };
    sanitize_filename_part(raw_domain)
}

fn detect_image_ext(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        ".jpg"
    } else {
        ".png"
    }
}

fn build_standalone_claims_value(sub: &MasterSubmission) -> serde_json::Value {
    let mut ai_used = sub.claims_json.ai_used.clone();
    if !ai_used.iter().any(|s| s.to_ascii_lowercase().contains("deepseek")) {
        ai_used.push(crate::netra_ai::PLAYBOOK_AI_USED_LABEL.to_string());
    }
    serde_json::json!({
        "seed_domain": sub.claims_json.seed_domain,
        "category_claim": sub.claims_json.category_claim,
        "found_at": sub.claims_json.found_at,
        "claims": sub.claims_json.claims,
        "cluster_claim": sub.claims_json.cluster_claim,
        "tools_used": sub.claims_json.tools_used,
        "ai_used": ai_used,
        "contact": sub.claims_json.contact,
    })
}

fn build_evidence_markdown(sub: &MasterSubmission, stem: &str) -> String {
    let seed = if sub.claims_json.seed_domain.is_empty() {
        stem
    } else {
        sub.claims_json.seed_domain.as_str()
    };
    let ai_str = if sub.claims_json.ai_used.is_empty() {
        crate::netra_ai::PLAYBOOK_AI_USED_LABEL.to_string()
    } else {
        sub.claims_json.ai_used.join(", ")
    };
    format!(
        "# Evidence Dossier: {seed}\n\n\
        - **Seed Domain**: `{seed}`\n\
        - **Observed URL**: `{}`\n\
        - **Category Claim**: `{}`\n\
        - **Status Internal**: `{}`\n\
        - **AI Used (Playbook Ready)**: `{ai_str}`\n\
        - **Tools Used**: {}\n\
        - **Found At**: `{}`\n\n\
        ## Ringkasan Bukti Teramati\n{}\n",
        sub.internal_tracking.observed_url,
        sub.claims_json.category_claim,
        sub.internal_tracking.status_internal,
        sub.claims_json.tools_used.join(", "),
        sub.claims_json.found_at.as_deref().unwrap_or("null"),
        sub.dossier_data.sampul.ringkasan,
    )
}

#[derive(Debug, Clone, Copy)]
pub struct ExportBundleItem<'a> {
    pub index: usize,
    pub submission: &'a MasterSubmission,
    pub tier: SecurityTier,
    pub screenshot_png: Option<&'a [u8]>,
}

pub fn bundle_base_stem(index: usize, submission: &MasterSubmission) -> String {
    let raw_domain = if !submission.claims_json.seed_domain.trim().is_empty() {
        submission.claims_json.seed_domain.as_str()
    } else {
        submission.internal_tracking.nama_situs.as_str()
    };
    let safe_domain = sanitize_filename_part(raw_domain);
    format!("{:04}_{}", index, safe_domain)
}

fn ensure_unique_ext_path(candidate: String, ext: &str, used: &mut HashSet<String>) -> String {
    if used.insert(candidate.clone()) {
        return candidate;
    }
    let stem = candidate.strip_suffix(ext).unwrap_or(&candidate);
    let mut dup_idx = 2usize;
    loop {
        let next = format!("{stem}_dup{dup_idx}{ext}");
        if used.insert(next.clone()) {
            return next;
        }
        dup_idx += 1;
    }
}

pub fn export_bundle_to_zip_bytes(
    items: &[ExportBundleItem<'_>],
    layout: PackageLayout,
    tier_filter: Option<SecurityTier>,
) -> Result<Vec<u8>, TemplateError> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    let json_opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let img_opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let dir_opts = SimpleFileOptions::default();

    let mut used_paths = HashSet::new();
    let mut created_dirs = HashSet::new();

    if matches!(
        layout,
        PackageLayout::JsonAndImageFlat | PackageLayout::PanitiaBulk
    ) {
        for dir in ["json/", "image/"] {
            if created_dirs.insert(dir.to_string()) {
                writer.add_directory(dir, dir_opts)?;
            }
        }
    }

    for item in items {
        if let Some(filter) = tier_filter
            && item.tier != filter
        {
            continue;
        }
        let stem = bundle_base_stem(item.index, item.submission);
        let dom_stem = domain_only_stem(item.submission);
        let tier_dir = item.tier.as_dir_name();

        if matches!(
            layout,
            PackageLayout::JsonAndImagePerTier | PackageLayout::PanitiaBulkPerTier
        ) {
            for dir in [format!("{tier_dir}/json/"), format!("{tier_dir}/image/")] {
                if created_dirs.insert(dir.clone()) {
                    writer.add_directory(dir, dir_opts)?;
                }
            }
        } else if matches!(layout, PackageLayout::PerLinkFolder | PackageLayout::PerLinkFolderPerTier) {
            let link_dir = if matches!(layout, PackageLayout::PerLinkFolderPerTier) {
                format!("{tier_dir}/{stem}/")
            } else {
                format!("{stem}/")
            };
            if created_dirs.insert(link_dir.clone()) {
                writer.add_directory(link_dir, dir_opts)?;
            }
        }

        let json_candidate = match layout {
            PackageLayout::JsonOnlyFlat => format!("{stem}.json"),
            PackageLayout::JsonOnlyPerTier => format!("{tier_dir}/{stem}.json"),
            PackageLayout::JsonAndImageFlat => format!("json/{stem}.json"),
            PackageLayout::JsonAndImagePerTier => format!("{tier_dir}/json/{stem}.json"),
            PackageLayout::PerLinkFolder => format!("{stem}/dossier.json"),
            PackageLayout::PerLinkFolderPerTier => format!("{tier_dir}/{stem}/dossier.json"),
            PackageLayout::PanitiaBulk => format!("json/{dom_stem}.json"),
            PackageLayout::PanitiaBulkPerTier => format!("{tier_dir}/json/{dom_stem}.json"),
        };
        let json_path = ensure_unique_ext_path(json_candidate, ".json", &mut used_paths);
        let json_bytes = if matches!(
            layout,
            PackageLayout::PanitiaBulk | PackageLayout::PanitiaBulkPerTier
        ) {
            serde_json::to_vec_pretty(&build_standalone_claims_value(item.submission))?
        } else {
            serde_json::to_vec_pretty(item.submission)?
        };
        writer.start_file(json_path, json_opts)?;
        writer.write_all(&json_bytes)?;

        if matches!(layout, PackageLayout::PerLinkFolder | PackageLayout::PerLinkFolderPerTier) {
            let folder_prefix = if matches!(layout, PackageLayout::PerLinkFolderPerTier) {
                format!("{tier_dir}/{stem}")
            } else {
                stem.clone()
            };
            let claims_path = ensure_unique_ext_path(
                format!("{folder_prefix}/claims.json"),
                ".json",
                &mut used_paths,
            );
            let claims_bytes = serde_json::to_vec_pretty(&build_standalone_claims_value(item.submission))?;
            writer.start_file(claims_path, json_opts)?;
            writer.write_all(&claims_bytes)?;

            let ev_path = ensure_unique_ext_path(
                format!("{folder_prefix}/evidence.md"),
                ".md",
                &mut used_paths,
            );
            let ev_md = build_evidence_markdown(item.submission, &stem);
            writer.start_file(ev_path, json_opts)?;
            writer.write_all(ev_md.as_bytes())?;
        }

        if matches!(
            layout,
            PackageLayout::JsonAndImageFlat
                | PackageLayout::JsonAndImagePerTier
                | PackageLayout::PerLinkFolder
                | PackageLayout::PerLinkFolderPerTier
                | PackageLayout::PanitiaBulk
                | PackageLayout::PanitiaBulkPerTier
        ) && let Some(png_bytes) = item.screenshot_png
        {
            let ext = detect_image_ext(png_bytes);
            let img_candidate = match layout {
                PackageLayout::JsonAndImageFlat => format!("image/{stem}.png"),
                PackageLayout::JsonAndImagePerTier => format!("{tier_dir}/image/{stem}.png"),
                PackageLayout::PerLinkFolder => format!("{stem}/{stem}.png"),
                PackageLayout::PerLinkFolderPerTier => format!("{tier_dir}/{stem}/{stem}.png"),
                PackageLayout::PanitiaBulk => format!("image/{dom_stem}{ext}"),
                PackageLayout::PanitiaBulkPerTier => format!("{tier_dir}/image/{dom_stem}{ext}"),
                _ => unreachable!(),
            };
            let img_path = ensure_unique_ext_path(
                img_candidate,
                if matches!(
                    layout,
                    PackageLayout::PanitiaBulk | PackageLayout::PanitiaBulkPerTier
                ) {
                    ext
                } else {
                    ".png"
                },
                &mut used_paths,
            );
            writer.start_file(img_path, img_opts)?;
            writer.write_all(png_bytes)?;
        }
    }

    let finished = writer.finish()?;
    Ok(finished.into_inner())
}

pub fn export_bundle_to_directory(
    items: &[ExportBundleItem<'_>],
    out_dir: &Path,
    layout: PackageLayout,
    tier_filter: Option<SecurityTier>,
) -> Result<(Vec<PathBuf>, usize, usize), TemplateError> {
    std::fs::create_dir_all(out_dir)?;
    if matches!(
        layout,
        PackageLayout::JsonAndImageFlat | PackageLayout::PanitiaBulk
    ) {
        std::fs::create_dir_all(out_dir.join("json"))?;
        std::fs::create_dir_all(out_dir.join("image"))?;
    }

    let mut used_paths = HashSet::new();
    let mut written_paths = Vec::new();
    let mut json_count = 0usize;
    let mut image_count = 0usize;

    for item in items {
        if let Some(filter) = tier_filter
            && item.tier != filter
        {
            continue;
        }
        let stem = bundle_base_stem(item.index, item.submission);
        let dom_stem = domain_only_stem(item.submission);
        let tier_dir = item.tier.as_dir_name();

        if matches!(
            layout,
            PackageLayout::JsonAndImagePerTier | PackageLayout::PanitiaBulkPerTier
        ) {
            std::fs::create_dir_all(out_dir.join(tier_dir).join("json"))?;
            std::fs::create_dir_all(out_dir.join(tier_dir).join("image"))?;
        }

        let json_candidate = match layout {
            PackageLayout::JsonOnlyFlat => format!("{stem}.json"),
            PackageLayout::JsonOnlyPerTier => format!("{tier_dir}/{stem}.json"),
            PackageLayout::JsonAndImageFlat => format!("json/{stem}.json"),
            PackageLayout::JsonAndImagePerTier => format!("{tier_dir}/json/{stem}.json"),
            PackageLayout::PerLinkFolder => format!("{stem}/dossier.json"),
            PackageLayout::PerLinkFolderPerTier => format!("{tier_dir}/{stem}/dossier.json"),
            PackageLayout::PanitiaBulk => format!("json/{dom_stem}.json"),
            PackageLayout::PanitiaBulkPerTier => format!("{tier_dir}/json/{dom_stem}.json"),
        };
        let json_rel = ensure_unique_ext_path(json_candidate, ".json", &mut used_paths);
        let json_full = out_dir.join(&json_rel);
        if let Some(parent) = json_full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json_bytes = if matches!(
            layout,
            PackageLayout::PanitiaBulk | PackageLayout::PanitiaBulkPerTier
        ) {
            serde_json::to_vec_pretty(&build_standalone_claims_value(item.submission))?
        } else {
            serde_json::to_vec_pretty(item.submission)?
        };
        std::fs::write(&json_full, json_bytes)?;
        written_paths.push(json_full);
        json_count += 1;

        if matches!(layout, PackageLayout::PerLinkFolder | PackageLayout::PerLinkFolderPerTier) {
            let folder_prefix = if matches!(layout, PackageLayout::PerLinkFolderPerTier) {
                format!("{tier_dir}/{stem}")
            } else {
                stem.clone()
            };
            let claims_rel = ensure_unique_ext_path(
                format!("{folder_prefix}/claims.json"),
                ".json",
                &mut used_paths,
            );
            let claims_full = out_dir.join(&claims_rel);
            std::fs::write(
                &claims_full,
                serde_json::to_vec_pretty(&build_standalone_claims_value(item.submission))?,
            )?;
            written_paths.push(claims_full);

            let ev_rel = ensure_unique_ext_path(
                format!("{folder_prefix}/evidence.md"),
                ".md",
                &mut used_paths,
            );
            let ev_full = out_dir.join(&ev_rel);
            std::fs::write(&ev_full, build_evidence_markdown(item.submission, &stem))?;
            written_paths.push(ev_full);
        }

        if matches!(
            layout,
            PackageLayout::JsonAndImageFlat
                | PackageLayout::JsonAndImagePerTier
                | PackageLayout::PerLinkFolder
                | PackageLayout::PerLinkFolderPerTier
                | PackageLayout::PanitiaBulk
                | PackageLayout::PanitiaBulkPerTier
        ) && let Some(png_bytes) = item.screenshot_png
        {
            let ext = detect_image_ext(png_bytes);
            let img_candidate = match layout {
                PackageLayout::JsonAndImageFlat => format!("image/{stem}.png"),
                PackageLayout::JsonAndImagePerTier => format!("{tier_dir}/image/{stem}.png"),
                PackageLayout::PerLinkFolder => format!("{stem}/{stem}.png"),
                PackageLayout::PerLinkFolderPerTier => format!("{tier_dir}/{stem}/{stem}.png"),
                PackageLayout::PanitiaBulk => format!("image/{dom_stem}{ext}"),
                PackageLayout::PanitiaBulkPerTier => format!("{tier_dir}/image/{dom_stem}{ext}"),
                _ => unreachable!(),
            };
            let img_rel = ensure_unique_ext_path(
                img_candidate,
                if matches!(
                    layout,
                    PackageLayout::PanitiaBulk | PackageLayout::PanitiaBulkPerTier
                ) {
                    ext
                } else {
                    ".png"
                },
                &mut used_paths,
            );
            let img_full = out_dir.join(&img_rel);
            if let Some(parent) = img_full.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&img_full, png_bytes)?;
            written_paths.push(img_full);
            image_count += 1;
        }
    }

    Ok((written_paths, json_count, image_count))
}

pub fn export_to_directory(
    items: &[ExportItem<'_>],
    out_dir: &Path,
    layout: ExportLayout,
    tier_filter: Option<SecurityTier>,
) -> Result<Vec<PathBuf>, TemplateError> {
    std::fs::create_dir_all(out_dir)?;
    let mut used_paths = HashSet::new();
    let mut written_paths = Vec::new();

    for item in items {
        if let Some(filter) = tier_filter
            && item.tier != filter
        {
            continue;
        }
        let rel_path = ensure_unique_archive_path(export_entry_path(item, layout), &mut used_paths);
        let full_path = out_dir.join(&rel_path);
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json_bytes = serde_json::to_vec_pretty(item.submission)?;
        std::fs::write(&full_path, json_bytes)?;
        written_paths.push(full_path);
    }

    Ok(written_paths)
}

pub fn validate_submission(
    submission: &MasterSubmission,
    catalog: &ItemCodeCatalog,
) -> Vec<String> {
    let mut warnings = Vec::new();

    if submission._schema_info.handbook_version != "1.0" {
        warnings.push(format!(
            "_schema_info.handbook_version must be \"1.0\", got \"{}\"",
            submission._schema_info.handbook_version
        ));
    }

    if submission.internal_tracking.nama_situs.trim().is_empty() {
        warnings.push("internal_tracking.nama_situs must not be empty".to_string());
    }

    let seed = submission.claims_json.seed_domain.trim();
    if !is_valid_seed_domain_str(seed) {
        warnings.push(format!(
            "claims_json.seed_domain '{}' is not a valid normalized Hackathon 303 seed_domain",
            submission.claims_json.seed_domain
        ));
    }

    if !catalog.is_allowed_category(&submission.claims_json.category_claim) {
        warnings.push(format!(
            "claims_json.category_claim '{}' is not in allowed_categories",
            submission.claims_json.category_claim
        ));
    }

    for (idx, claim) in submission.claims_json.claims.iter().enumerate() {
        if catalog.find(&claim.item_code).is_none() {
            warnings.push(format!(
                "claims_json.claims[{idx}] references unknown item_code '{}'",
                claim.item_code
            ));
        }
        if claim.evidence_page < 1 {
            warnings.push(format!(
                "claims_json.claims[{idx}] evidence_page must be >= 1, got {}",
                claim.evidence_page
            ));
        }
    }

    if !seed.is_empty()
        && submission
            .claims_json
            .cluster_claim
            .iter()
            .any(|m| m.eq_ignore_ascii_case(seed))
    {
        warnings.push(format!(
            "claims_json.cluster_claim repeats own seed_domain '{seed}'"
        ));
    }

    if let Some(submit_str) = &submission.dossier_data.sampul.waktu_submit
        && DateTime::parse_from_rfc3339(submit_str).is_err()
    {
        warnings.push(format!(
            "dossier_data.sampul.waktu_submit '{submit_str}' is not valid RFC3339/ISO 8601 with timezone"
        ));
    }

    if let Some(found_at_str) = &submission.claims_json.found_at {
        match DateTime::parse_from_rfc3339(found_at_str) {
            Ok(found_dt) => {
                let ref_utc = submission
                    .dossier_data
                    .sampul
                    .waktu_submit
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(Utc::now);
                let age = ref_utc.signed_duration_since(found_dt.with_timezone(&Utc));
                let max_hours = i64::from(catalog.rules_summary.found_at_max_age_hours);
                if age.num_seconds() > max_hours * 3600 {
                    warnings.push(format!(
                        "claims_json.found_at exceeds {max_hours}h max age limit"
                    ));
                } else if age.num_seconds() < -300 {
                    warnings.push(
                        "claims_json.found_at is in the future relative to submission reference time"
                            .to_string(),
                    );
                }
            }
            Err(_) => {
                warnings.push(format!(
                    "claims_json.found_at '{found_at_str}' is not valid RFC3339/ISO 8601 with timezone"
                ));
            }
        }
    }

    if submission
        .dossier_data
        .akses_lebih_dalam_dan_info_sensitif
        .deep_write
        .terbukti
    {
        warnings.push(
            "R4 compliance violation: deep_write.terbukti must remain false".to_string(),
        );
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MASTER_TEMPLATE_JSON;
    use crate::models::NormalizedRecord;
    use serde_json::Value;

    fn sample_filtered_record(index: usize, domain: &str) -> FilteredRecord {
        FilteredRecord {
            index,
            intent_bucket: IntentBucket::JudolDirect,
            intent_reason: "Kategori langsung: Judi Online (Judol)".to_string(),
            record: NormalizedRecord {
                raw: RawCsvRow {
                    row_number: index,
                    link: format!("https://www.{domain}/slot"),
                    bentuk_catat: domain.to_string(),
                    tingkat_verifikasi: "Mudah".to_string(),
                    status_audit: "Prioritas cek akhir".to_string(),
                    kategori_asal: "Judi Online (Judol)".to_string(),
                    sumber_data: "test".to_string(),
                    overlap_antrean_iqbal: "tidak".to_string(),
                    alasan: "Slot gacor".to_string(),
                    prioritas_tindak_lanjut: "Prioritas".to_string(),
                },
                seed_domain: domain.to_string(),
                observed_url: format!("https://www.{domain}/slot"),
                etld_plus_one: Some(domain.to_string()),
                is_valid_seed_domain: true,
                is_synthetic_tld: false,
                is_defacement_suspect: false,
                is_non_clearnet: false,
                is_ip_or_localhost: false,
                is_missing_link: false,
                safety_flags: Vec::new(),
                sibling_subdomains: vec![format!("m.{domain}")],
                normalization_warnings: Vec::new(),
            },
        }
    }

    #[test]
    fn default_master_submission_matches_embedded_template_verbatim() {
        let generated = serde_json::to_value(MasterSubmission::default()).unwrap();
        let template: Value = serde_json::from_str(MASTER_TEMPLATE_JSON).unwrap();
        assert_eq!(generated, template);
    }

    #[test]
    fn selection_spec_serialization_and_bounds() {
        assert_eq!(serde_json::to_string(&SelectionSpec::All).unwrap(), "\"all\"");
        assert_eq!(
            serde_json::to_string(&SelectionSpec::Count(10)).unwrap(),
            "{\"count\":10}"
        );
        assert_eq!(
            serde_json::to_string(&SelectionSpec::Range {
                start: 10,
                end: 200
            })
            .unwrap(),
            "{\"range\":{\"start\":10,\"end\":200}}"
        );

        assert_eq!(resolve_selection_bounds(&SelectionSpec::All, 5).unwrap(), 0..5);
        assert_eq!(
            resolve_selection_bounds(&SelectionSpec::Range { start: 2, end: 4 }, 5).unwrap(),
            1..4
        );
        assert!(matches!(
            resolve_selection_bounds(&SelectionSpec::Count(0), 5),
            Err(TemplateError::InvalidCount { .. })
        ));
        assert!(matches!(
            resolve_selection_bounds(&SelectionSpec::Count(6), 5),
            Err(TemplateError::InvalidCount { .. })
        ));
        assert!(matches!(
            resolve_selection_bounds(&SelectionSpec::Range { start: 0, end: 3 }, 5),
            Err(TemplateError::InvalidRange { .. })
        ));
        assert!(matches!(
            resolve_selection_bounds(&SelectionSpec::Range { start: 4, end: 2 }, 5),
            Err(TemplateError::InvalidRange { .. })
        ));

        assert_eq!(
            resolve_selection_bounds_clamped(&SelectionSpec::Count(999), 5).unwrap(),
            0..5
        );
        assert_eq!(
            resolve_selection_bounds_clamped(&SelectionSpec::Range { start: 10, end: 20 }, 5)
                .unwrap(),
            0..0
        );
    }

    #[test]
    fn builder_populates_deterministic_fields_without_fabricating_live_data() {
        let rec = sample_filtered_record(1, "gacormaxwin88.com");
        let sub = build_submission_with_timestamp(&rec, Some("2026-12-04T20:00:00+07:00"));
        assert_eq!(sub.internal_tracking.nama_situs, "gacormaxwin88.com");
        assert_eq!(sub.claims_json.seed_domain, "gacormaxwin88.com");
        assert_eq!(sub.claims_json.found_at, None);
        assert!(sub.claims_json.claims.is_empty());
        assert!(sub.claims_json.ai_used.is_empty());
        assert_eq!(sub.dossier_data.bukti_aktif.http_status, None);
        assert!(sub.dossier_data.bukti_aktif.ip_publik.is_empty());
        assert!(
            !sub.dossier_data
                .akses_lebih_dalam_dan_info_sensitif
                .deep_write
                .terbukti
        );
        assert_eq!(sub.dossier_data.klaster_operator.anggota.len(), 1);
        assert_eq!(
            sub.dossier_data.klaster_operator.anggota[0].domain,
            "m.gacormaxwin88.com"
        );

        let catalog = ItemCodeCatalog::from_embedded().unwrap();
        assert!(validate_submission(&sub, &catalog).is_empty());
    }

    #[test]
    fn zip_export_supports_flat_and_per_tier_layouts() {
        let rec1 = sample_filtered_record(1, "ketat303.com");
        let rec2 = sample_filtered_record(2, "sedang303.com");
        let rec3 = sample_filtered_record(3, "lemah303.com");
        let s1 = build_submission_with_timestamp(&rec1, Some("2026-12-04T20:00:00+07:00"));
        let s2 = build_submission_with_timestamp(&rec2, Some("2026-12-04T20:00:00+07:00"));
        let s3 = build_submission_with_timestamp(&rec3, Some("2026-12-04T20:00:00+07:00"));

        let items = [
            ExportItem {
                index: 1,
                submission: &s1,
                tier: SecurityTier::KeamananKetat,
            },
            ExportItem {
                index: 2,
                submission: &s2,
                tier: SecurityTier::KeamananSedang,
            },
            ExportItem {
                index: 3,
                submission: &s3,
                tier: SecurityTier::KeamananLemah,
            },
        ];

        let flat_zip = export_to_zip_bytes(&items, ExportLayout::Flat, None).unwrap();
        let mut flat_arch = zip::ZipArchive::new(Cursor::new(flat_zip)).unwrap();
        assert_eq!(flat_arch.len(), 3);
        assert_eq!(
            flat_arch.by_index(0).unwrap().name().unwrap(),
            "0001_ketat303.com.json"
        );

        let tier_zip = export_to_zip_bytes(&items, ExportLayout::PerTier, None).unwrap();
        let mut tier_arch = zip::ZipArchive::new(Cursor::new(tier_zip)).unwrap();
        assert_eq!(tier_arch.len(), 3);
        let names: Vec<String> = (0..tier_arch.len())
            .map(|i| tier_arch.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert!(names.contains(&"keamanan_ketat/0001_ketat303.com.json".to_string()));
        assert!(names.contains(&"keamanan_sedang/0002_sedang303.com.json".to_string()));
        assert!(names.contains(&"keamanan_lemah/0003_lemah303.com.json".to_string()));
    }

    #[test]
    fn validate_submission_flags_future_found_at_and_invalid_waktu_submit() {
        let rec = sample_filtered_record(1, "valid303.com");
        let mut sub = build_submission_with_timestamp(&rec, Some("2026-12-04T20:00:00+07:00"));
        let catalog = ItemCodeCatalog::from_embedded().unwrap();

        sub.claims_json.found_at = Some("2026-12-06T00:00:00+07:00".to_string());
        sub.dossier_data.sampul.waktu_submit = Some("2026-12-04T00:00:00+07:00".to_string());
        let future_warnings = validate_submission(&sub, &catalog);
        assert!(
            future_warnings
                .iter()
                .any(|w| w.contains("in the future")),
            "expected future found_at warning, got: {future_warnings:?}"
        );

        sub.claims_json.found_at = None;
        sub.dossier_data.sampul.waktu_submit = Some("not-an-rfc3339-date".to_string());
        let submit_warnings = validate_submission(&sub, &catalog);
        assert!(
            submit_warnings
                .iter()
                .any(|w| w.contains("waktu_submit") && w.contains("not valid RFC3339")),
            "expected invalid waktu_submit warning, got: {submit_warnings:?}"
        );
    }
}
