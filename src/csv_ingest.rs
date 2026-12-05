use std::collections::HashSet;
use std::path::Path;

use thiserror::Error;

use crate::DEFAULT_CSV_PATH;
use crate::models::{CsvSchemaMode, IngestedCsv, IngestionSummary, RawCsvRow};

#[derive(Debug, Error)]
pub enum CsvIngestError {
    #[error("Failed to read CSV file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Uploaded CSV input is empty")]
    EmptyInput,
    #[error("CSV input is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("CSV parsing error: {0}")]
    CsvParse(#[from] csv::Error),
    #[error(
        "Missing required URL/domain column (expected one of: link, url, candidate_url, domain, seed_domain, target, situs, website)"
    )]
    MissingLinkColumn,
    #[error("CSV contains headers but zero data rows")]
    NoDataRows,
}

fn normalize_header(header: &str) -> String {
    header
        .trim()
        .trim_start_matches('\u{FEFF}')
        .to_ascii_lowercase()
        .replace([' ', '-'], "_")
}

fn find_col(headers: &[String], aliases: &[&str]) -> Option<usize> {
    aliases
        .iter()
        .find_map(|alias| headers.iter().position(|h| h == alias))
}

fn read_field(record: &csv::StringRecord, idx: Option<usize>) -> String {
    idx.and_then(|i| record.get(i))
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn load_default_csv() -> Result<IngestedCsv, CsvIngestError> {
    load_csv_file(DEFAULT_CSV_PATH)
}

pub fn load_csv_file(path: impl AsRef<Path>) -> Result<IngestedCsv, CsvIngestError> {
    let path_ref = path.as_ref();
    let bytes = std::fs::read(path_ref).map_err(|source| CsvIngestError::Io {
        path: path_ref.display().to_string(),
        source,
    })?;
    parse_csv_bytes(&bytes, Some(&path_ref.display().to_string()))
}

pub fn parse_csv_bytes(
    bytes: &[u8],
    source_name: Option<&str>,
) -> Result<IngestedCsv, CsvIngestError> {
    if bytes.is_empty() {
        return Err(CsvIngestError::EmptyInput);
    }

    let stripped = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let text = std::str::from_utf8(stripped)?;
    if text.trim().is_empty() {
        return Err(CsvIngestError::EmptyInput);
    }

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(text.as_bytes());

    let raw_headers = reader.headers()?.clone();
    let detected_headers: Vec<String> = raw_headers.iter().map(|h| h.trim().to_string()).collect();
    let norm_headers: Vec<String> = raw_headers.iter().map(normalize_header).collect();

    let link_idx = find_col(
        &norm_headers,
        &[
            "link",
            "url",
            "candidate_url",
            "domain",
            "seed_domain",
            "target",
            "situs",
            "website",
        ],
    )
    .ok_or(CsvIngestError::MissingLinkColumn)?;

    let bentuk_catat_idx = find_col(&norm_headers, &["bentuk_catat", "recorded_form", "host"]);
    let tingkat_verifikasi_idx = find_col(
        &norm_headers,
        &["tingkat_verifikasi", "verifikasi", "verification_level"],
    );
    let status_audit_idx = find_col(&norm_headers, &["status_audit", "audit_status", "status"]);
    let kategori_asal_idx = find_col(
        &norm_headers,
        &["kategori_asal", "kategori", "category", "label", "intent"],
    );
    let sumber_data_idx = find_col(&norm_headers, &["sumber_data", "source", "sumber"]);
    let overlap_idx = find_col(&norm_headers, &["overlap_antrean_iqbal", "overlap"]);
    let alasan_idx = find_col(
        &norm_headers,
        &["alasan", "notes", "note", "reason", "keterangan", "catatan"],
    );
    let prioritas_idx = find_col(
        &norm_headers,
        &[
            "prioritas_tindak_lanjut",
            "prioritas",
            "priority",
            "tindak_lanjut",
        ],
    );

    let rifsan_expected = [
        "link",
        "bentuk_catat",
        "tingkat_verifikasi",
        "status_audit",
        "kategori_asal",
        "sumber_data",
        "overlap_antrean_iqbal",
        "alasan",
        "prioritas_tindak_lanjut",
    ];
    let schema_mode = if rifsan_expected
        .iter()
        .all(|col| norm_headers.iter().any(|h| h == col))
    {
        CsvSchemaMode::RifsanFull
    } else {
        CsvSchemaMode::FlexibleAlias
    };

    let mut rows = Vec::new();
    let mut empty_link_rows = 0usize;
    let mut duplicate_link_rows = 0usize;
    let mut seen_links = HashSet::new();
    let mut warnings = Vec::new();

    for (idx, record_res) in reader.records().enumerate() {
        let record = record_res?;
        let link = read_field(&record, Some(link_idx));
        if link.is_empty() {
            empty_link_rows += 1;
        } else if !seen_links.insert(link.to_ascii_lowercase()) {
            duplicate_link_rows += 1;
        }

        rows.push(RawCsvRow {
            row_number: idx + 1,
            link,
            bentuk_catat: read_field(&record, bentuk_catat_idx),
            tingkat_verifikasi: read_field(&record, tingkat_verifikasi_idx),
            status_audit: read_field(&record, status_audit_idx),
            kategori_asal: read_field(&record, kategori_asal_idx),
            sumber_data: read_field(&record, sumber_data_idx),
            overlap_antrean_iqbal: read_field(&record, overlap_idx),
            alasan: read_field(&record, alasan_idx),
            prioritas_tindak_lanjut: read_field(&record, prioritas_idx),
        });
    }

    if rows.is_empty() {
        warnings.push("CSV contains headers but zero data rows".to_string());
    }
    if empty_link_rows > 0 {
        warnings.push(format!(
            "{empty_link_rows} row(s) have empty link/URL values and will be quarantined"
        ));
    }

    let summary = IngestionSummary {
        source: source_name.unwrap_or("uploaded_csv").to_string(),
        total_rows: rows.len(),
        empty_link_rows,
        quarantined_empty_link: empty_link_rows,
        duplicate_link_rows,
        schema_mode,
        detected_headers,
        warnings,
    };

    Ok(IngestedCsv { rows, summary })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_lf_quoted_fields_and_aliases() {
        let mut bytes = Vec::from(b"\xEF\xBB\xBF".as_slice());
        bytes.extend_from_slice(
            br#"URL,Category,Notes
https://quoted-slot.com/,"Judi Online (Judol)","Bukti ""slot gacor"", deposit QRIS, aktif"
https://alias-target303.com/,judol_potential,"Cek halaman"
"#,
        );
        let parsed = parse_csv_bytes(&bytes, Some("test.csv")).expect("BOM + LF + aliases should parse");
        assert_eq!(parsed.summary.total_rows, 2);
        assert_eq!(parsed.summary.schema_mode, CsvSchemaMode::FlexibleAlias);
        assert_eq!(parsed.rows[0].link, "https://quoted-slot.com/");
        assert_eq!(parsed.rows[0].kategori_asal, "Judi Online (Judol)");
        assert_eq!(
            parsed.rows[0].alasan,
            r#"Bukti "slot gacor", deposit QRIS, aktif"#
        );
        assert_eq!(parsed.rows[1].kategori_asal, "judol_potential");
    }

    #[test]
    fn header_only_csv_yields_zero_rows_cleanly() {
        let csv = b"link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal\n";
        let parsed = parse_csv_bytes(csv, Some("header_only.csv")).expect("header-only must succeed");
        assert_eq!(parsed.summary.total_rows, 0);
        assert!(parsed.rows.is_empty());
        assert!(!parsed.summary.warnings.is_empty());
    }

    #[test]
    fn rejects_empty_bad_utf8_missing_link_and_mismatched_columns() {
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
            parse_csv_bytes(b"link,kategori\nhttps://a.com/,judol,extra_col\n", None),
            Err(CsvIngestError::CsvParse(_))
        ));
    }
}
