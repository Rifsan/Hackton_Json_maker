use std::collections::HashSet;

use csv::{ReaderBuilder, StringRecord};
use serde::Serialize;
use url::{Host, Url};

const ADDRESSES: &[&str] = &["url", "link", "observed_url", "url_indikator_json"];
const DOMAINS: &[&str] = &["host", "seed_domain", "domain", "bentuk_catat", "norm_key"];
const CATEGORIES: &[&str] = &[
    "kategori_asal",
    "kategori",
    "category",
    "kelompok_audit_json",
    "jenis_asal",
];
const TITLES: &[&str] = &["title", "page_title", "nama_situs", "merek_terkait", "name"];
const SOURCES: &[&str] = &["sumber_penemuan", "sumber_data", "source", "file_sumber"];
const REFERENCES: &[&str] = &[
    "bukti_url_atau_screenshot",
    "referensi_publik",
    "referensi_kasus_publik",
];
const NOTES: &[&str] = &["alasan_dicurigai", "alasan", "catatan", "note"];

#[derive(Debug, Serialize)]
pub struct Bundle {
    pub schema_version: u8,
    pub summary: Summary,
    pub records: Vec<Draft>,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub source_rows: usize,
    pub drafts: usize,
    pub duplicates: usize,
    pub skipped: usize,
}

#[derive(Debug, Serialize)]
pub struct Draft {
    pub source_row: u64,
    pub internal_tracking: Tracking,
    pub claims_json: Claims,
    pub dossier_data: Dossier,
}

#[derive(Debug, Serialize)]
pub struct Tracking {
    pub nama_situs: String,
    pub observed_url: Option<String>,
    pub status_internal: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Claims {
    pub seed_domain: String,
    pub kategori_sumber: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Dossier {
    pub sumber: Option<String>,
    pub referensi: Option<String>,
    pub catatan: Option<String>,
}

pub fn convert_csv(bytes: &[u8]) -> Result<Bundle, String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let delimiter = guess_delimiter(bytes);
    let mut reader = ReaderBuilder::new().delimiter(delimiter).from_reader(bytes);
    let header = reader.headers().map_err(|e| e.to_string())?;
    let headers: Vec<_> = header.iter().map(header_key).collect();
    if !ADDRESSES
        .iter()
        .chain(DOMAINS)
        .any(|key| headers.iter().any(|h| h.as_str() == *key))
    {
        return Err("CSV perlu kolom URL, link, host, atau domain.".to_owned());
    }
    let mut summary = Summary::default();
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for (index, row) in reader.records().enumerate() {
        let row = row.map_err(|e| format!("CSV tidak dapat dibaca: {e}"))?;
        summary.source_rows += 1;
        let url_and_domain = cell(&row, &headers, ADDRESSES).and_then(|value| {
            value
                .split(" | ")
                .find_map(|part| parse_address(part).map(|parsed| (part.trim().to_owned(), parsed)))
        });
        let (domain, observed_url, key) = if let Some((value, (domain, key))) = url_and_domain {
            (domain, Some(value), key)
        } else if let Some((domain, _)) =
            cell(&row, &headers, DOMAINS).and_then(|host| parse_address(host))
        {
            let key = domain.clone();
            (domain, None, key)
        } else {
            summary.skipped += 1;
            continue;
        };
        if !seen.insert(key) {
            summary.duplicates += 1;
            continue;
        }
        let source_row = row.position().map_or(index as u64 + 2, |p| p.line());
        records.push(Draft {
            source_row,
            internal_tracking: Tracking {
                nama_situs: cell(&row, &headers, TITLES).unwrap_or(&domain).to_owned(),
                observed_url,
                status_internal: "draft_baru",
            },
            claims_json: Claims {
                seed_domain: domain,
                kategori_sumber: cell(&row, &headers, CATEGORIES).map(str::to_owned),
            },
            dossier_data: Dossier {
                sumber: cell(&row, &headers, SOURCES).map(str::to_owned),
                referensi: cell(&row, &headers, REFERENCES).map(str::to_owned),
                catatan: cell(&row, &headers, NOTES).map(str::to_owned),
            },
        });
    }
    summary.drafts = records.len();
    Ok(Bundle {
        schema_version: 1,
        summary,
        records,
    })
}

fn header_key(value: &str) -> String {
    value.trim().to_ascii_lowercase().replace([' ', '-'], "_")
}

fn cell<'a>(row: &'a StringRecord, headers: &[String], names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|name| {
        headers
            .iter()
            .position(|key| key.as_str() == *name)
            .and_then(|index| row.get(index))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    })
}

fn guess_delimiter(bytes: &[u8]) -> u8 {
    let mut best = (0, b',');
    for delimiter in [b',', b';', b'\t'] {
        let mut reader = ReaderBuilder::new().delimiter(delimiter).from_reader(bytes);
        if let Ok(header) = reader.headers() {
            let count = header
                .iter()
                .map(header_key)
                .filter(|key| {
                    ADDRESSES
                        .iter()
                        .chain(DOMAINS)
                        .any(|name| key.as_str() == *name)
                })
                .count();
            if count > best.0 {
                best = (count, delimiter);
            }
        }
    }
    best.1
}

fn parse_address(raw: &str) -> Option<(String, String)> {
    let cleaned = raw.trim().replace("[.]", ".");
    if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
        return None;
    }
    let address = if let Some(rest) = cleaned.strip_prefix("hxxps://") {
        format!("https://{rest}")
    } else if let Some(rest) = cleaned.strip_prefix("hxxp://") {
        format!("http://{rest}")
    } else if cleaned.contains("://") {
        cleaned
    } else {
        format!("https://{cleaned}")
    };
    let parsed = Url::parse(&address).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let Host::Domain(host) = parsed.host()? else {
        return None;
    };
    let host = host.trim_end_matches('.');
    let domain = host.strip_prefix("www.").unwrap_or(host);
    if !domain.contains('.')
        || domain.ends_with(".onion")
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return None;
    }
    let mut key = domain.to_owned();
    if let Some(port) = parsed.port() {
        key.push_str(&format!(":{port}"));
    }
    key.push_str(parsed.path().trim_end_matches('/'));
    if let Some(query) = parsed.query() {
        key.push('?');
        key.push_str(query);
    }
    Some((domain.to_owned(), key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_quoted_fields_and_deduplicates_only_matching_pages() {
        let data = b"link,kategori_asal,alasan\nhttps://www.demo.example/one/,Test,\"A, B\"\nhttp://demo.example/one,Test,Duplicate\nhttps://demo.example/two,Test,Other\n";
        let out = convert_csv(data).unwrap();
        assert_eq!(out.summary.drafts, 2);
        assert_eq!(out.summary.duplicates, 1);
        assert_eq!(out.records[0].dossier_data.catatan.as_deref(), Some("A, B"));
        assert_eq!(out.records[1].source_row, 4);
    }

    #[test]
    fn accepts_host_only_and_defanged_sentinel_rows() {
        let data = b"\xef\xbb\xbfhost;url_indikator_json;kelompok_audit_json\nsite.example;;Sample\nother.example;hxxps://other[.]example/page;Imported\n";
        let out = convert_csv(data).unwrap();
        assert_eq!(out.summary.drafts, 2);
        assert!(out.records[0].internal_tracking.observed_url.is_none());
        assert_eq!(
            out.records[1].internal_tracking.observed_url.as_deref(),
            Some("hxxps://other[.]example/page")
        );
    }

    #[test]
    fn rejects_invalid_input_and_skips_non_web_addresses() {
        assert!(convert_csv(b"label,value\na,b\n").is_err());
        assert!(convert_csv(b"url,category\nvalid.example\n").is_err());
        let out =
            convert_csv(b"url\nfile://a.example/test\nhttps://name:pass@a.example/\n").unwrap();
        assert_eq!(out.summary.skipped, 2);
        assert!(out.records.is_empty());
    }
}
