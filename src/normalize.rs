use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;
use thiserror::Error;
use url::{Host, Url};

use crate::models::{NormalizedRecord, RawCsvRow};

static INSTITUTIONAL_CCTLD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\.(?:edu|gov|ac|go|sch)\.[a-z]{2}$")
        .expect("institutional ccTLD regex must compile")
});

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    #[error("Link/URL is empty")]
    EmptyLink,
    #[error("URL exceeds 300-character Hackathon 303 limit ({len} chars)")]
    UrlTooLong { len: usize },
    #[error("Unsupported URL scheme: {0}")]
    UnsupportedScheme(String),
    #[error("Malformed URL")]
    InvalidUrl,
    #[error("URL has no host")]
    EmptyHost,
    #[error("IP literal host is not allowed as seed_domain")]
    IpLiteralRejected,
    #[error("Localhost is not allowed as seed_domain")]
    LocalhostRejected,
    #[error("Non-clearnet .onion host is excluded from seed_domain")]
    OnionRejected,
    #[error("Invalid domain label in host '{0}'")]
    InvalidDomainLabel(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDomain {
    pub seed_domain: String,
    pub observed_url: String,
    pub etld_plus_one: String,
    pub is_synthetic_tld: bool,
    pub is_defacement_suspect: bool,
}

pub fn is_synthetic_tld_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower.ends_with(".test") || lower.ends_with(".example")
}

pub fn is_defacement_suspect_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    const EXACT_SUFFIXES: [&str; 9] = [
        ".ac.id",
        ".go.id",
        ".sch.id",
        ".mil.id",
        ".desa.id",
        ".ponpes.id",
        ".edu",
        ".gov",
        ".mil",
    ];
    EXACT_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
        || INSTITUTIONAL_CCTLD_RE.is_match(&lower)
}

fn is_localhost_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "localhost.localdomain"
        || host.ends_with(".localhost.localdomain")
}

fn is_valid_rfc3986_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-')
}

pub fn is_valid_domain_labels(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    true
}

pub fn is_valid_seed_domain_str(domain: &str) -> bool {
    if domain.is_empty() || domain != domain.to_ascii_lowercase() {
        return false;
    }
    if domain.starts_with("www.") {
        return false;
    }
    if is_localhost_host(domain) {
        return false;
    }
    if domain == "onion" || domain.ends_with(".onion") {
        return false;
    }
    if domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    is_valid_domain_labels(domain)
}

pub fn extract_etld_plus_one(host: &str) -> String {
    psl::domain_str(host).unwrap_or(host).to_string()
}

pub fn normalize_seed_domain(raw_link: &str) -> Result<NormalizedDomain, NormalizeError> {
    let trimmed = raw_link.trim();
    if trimmed.is_empty() {
        return Err(NormalizeError::EmptyLink);
    }

    let char_len = trimmed.chars().count();
    if char_len > 300 {
        return Err(NormalizeError::UrlTooLong { len: char_len });
    }

    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(NormalizeError::InvalidUrl);
    }

    let observed_url = trimmed.to_string();

    let scheme_delim = trimmed.find("://").filter(|&idx| {
        let prefix = &trimmed[..idx];
        !prefix.contains(['/', '?', '#']) && is_valid_rfc3986_scheme(prefix)
    });

    let parse_target = if let Some(idx) = scheme_delim {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(NormalizeError::UnsupportedScheme(scheme.to_string()));
        }
        trimmed.to_string()
    } else {
        let lower_prefix = trimmed.to_ascii_lowercase();
        for blocked_scheme in ["javascript:", "data:", "vbscript:", "file:", "mailto:", "tel:"] {
            if lower_prefix.starts_with(blocked_scheme) {
                return Err(NormalizeError::UnsupportedScheme(
                    blocked_scheme.trim_end_matches(':').to_string(),
                ));
            }
        }
        format!("https://{trimmed}")
    };

    let parsed = Url::parse(&parse_target).map_err(|_| NormalizeError::InvalidUrl)?;
    let host_enum = parsed.host().ok_or(NormalizeError::EmptyHost)?;

    let raw_host = match host_enum {
        Host::Ipv4(_) | Host::Ipv6(_) => return Err(NormalizeError::IpLiteralRejected),
        Host::Domain(dom) => dom,
    };

    let mut host = raw_host
        .strip_suffix('.')
        .unwrap_or(raw_host)
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(NormalizeError::EmptyHost);
    }

    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Err(NormalizeError::IpLiteralRejected);
    }

    if is_localhost_host(&host) {
        return Err(NormalizeError::LocalhostRejected);
    }

    if let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_string();
    }

    if host.is_empty() {
        return Err(NormalizeError::EmptyHost);
    }
    if is_localhost_host(&host) {
        return Err(NormalizeError::LocalhostRejected);
    }
    if host == "onion" || host.ends_with(".onion") {
        return Err(NormalizeError::OnionRejected);
    }
    if !is_valid_domain_labels(&host) {
        return Err(NormalizeError::InvalidDomainLabel(host));
    }

    let etld_plus_one = extract_etld_plus_one(&host);
    let is_synthetic_tld = is_synthetic_tld_host(&host);
    let is_defacement_suspect = is_defacement_suspect_host(&host);

    Ok(NormalizedDomain {
        seed_domain: host,
        observed_url,
        etld_plus_one,
        is_synthetic_tld,
        is_defacement_suspect,
    })
}

pub fn normalize_row(row: &RawCsvRow) -> NormalizedRecord {
    let observed_url = row.link.trim().to_string();
    match normalize_seed_domain(&row.link) {
        Ok(norm) => {
            let mut safety_flags = Vec::new();
            if norm.is_defacement_suspect {
                safety_flags.push("defacement_suspect".to_string());
            }
            if norm.is_synthetic_tld {
                safety_flags.push("synthetic_tld".to_string());
            }
            NormalizedRecord {
                raw: row.clone(),
                seed_domain: norm.seed_domain,
                observed_url: norm.observed_url,
                etld_plus_one: Some(norm.etld_plus_one),
                is_valid_seed_domain: true,
                is_synthetic_tld: norm.is_synthetic_tld,
                is_defacement_suspect: norm.is_defacement_suspect,
                is_non_clearnet: false,
                is_ip_or_localhost: false,
                is_missing_link: false,
                safety_flags,
                sibling_subdomains: Vec::new(),
                normalization_warnings: Vec::new(),
            }
        }
        Err(err) => {
            let is_missing_link = matches!(err, NormalizeError::EmptyLink);
            let is_non_clearnet = matches!(err, NormalizeError::OnionRejected);
            let is_ip_or_localhost = matches!(
                err,
                NormalizeError::IpLiteralRejected | NormalizeError::LocalhostRejected
            );
            NormalizedRecord {
                raw: row.clone(),
                seed_domain: String::new(),
                observed_url,
                etld_plus_one: None,
                is_valid_seed_domain: false,
                is_synthetic_tld: false,
                is_defacement_suspect: false,
                is_non_clearnet,
                is_ip_or_localhost,
                is_missing_link,
                safety_flags: Vec::new(),
                sibling_subdomains: Vec::new(),
                normalization_warnings: vec![err.to_string()],
            }
        }
    }
}

pub fn populate_sibling_subdomains(records: &mut [NormalizedRecord]) {
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen_per_group: HashMap<String, HashSet<String>> = HashMap::new();

    for rec in records.iter() {
        if !rec.is_valid_seed_domain || rec.seed_domain.is_empty() {
            continue;
        }
        if let Some(etld) = &rec.etld_plus_one {
            let seen = seen_per_group.entry(etld.clone()).or_default();
            if seen.insert(rec.seed_domain.clone()) {
                groups
                    .entry(etld.clone())
                    .or_default()
                    .push(rec.seed_domain.clone());
            }
        }
    }

    for rec in records.iter_mut() {
        rec.sibling_subdomains.clear();
        if !rec.is_valid_seed_domain || rec.seed_domain.is_empty() {
            continue;
        }
        if let Some(etld) = &rec.etld_plus_one
            && let Some(members) = groups.get(etld)
        {
            for member in members {
                if member != &rec.seed_domain {
                    rec.sibling_subdomains.push(member.clone());
                }
            }
        }
    }
}

pub fn normalize_rows(rows: &[RawCsvRow]) -> Vec<NormalizedRecord> {
    let mut normalized: Vec<NormalizedRecord> = rows.iter().map(normalize_row).collect();
    populate_sibling_subdomains(&mut normalized);
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row_with_link(link: &str) -> RawCsvRow {
        RawCsvRow {
            row_number: 1,
            link: link.to_string(),
            bentuk_catat: String::new(),
            tingkat_verifikasi: String::new(),
            status_audit: String::new(),
            kategori_asal: String::new(),
            sumber_data: String::new(),
            overlap_antrean_iqbal: String::new(),
            alasan: String::new(),
            prioritas_tindak_lanjut: String::new(),
        }
    }

    #[test]
    fn normalizes_www_uppercase_port_path_query_fragment_and_userinfo() {
        let res = normalize_seed_domain("https://WWW.GacorMaxwin88.COM:8443/slot/rtp?ref=promo#top")
            .expect("should normalize");
        assert_eq!(res.seed_domain, "gacormaxwin88.com");
        assert_eq!(
            res.observed_url,
            "https://WWW.GacorMaxwin88.COM:8443/slot/rtp?ref=promo#top"
        );
        assert_eq!(res.etld_plus_one, "gacormaxwin88.com");

        let trailing = normalize_seed_domain("https://user:pass@trailing-dot303.com./slot")
            .expect("should normalize trailing dot and userinfo");
        assert_eq!(trailing.seed_domain, "trailing-dot303.com");
        assert_eq!(trailing.etld_plus_one, "trailing-dot303.com");
    }

    #[test]
    fn strips_only_single_leading_www() {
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
        assert_eq!(
            normalize_seed_domain("https://www.www.double303.com/")
                .unwrap()
                .seed_domain,
            "www.double303.com"
        );
    }

    #[test]
    fn rejects_empty_ip_localhost_onion_too_long_scheme_and_single_label() {
        assert_eq!(normalize_seed_domain("   "), Err(NormalizeError::EmptyLink));
        assert_eq!(
            normalize_seed_domain("https://192.168.1.50:8080/admin"),
            Err(NormalizeError::IpLiteralRejected)
        );
        assert_eq!(
            normalize_seed_domain("127.0.0.1"),
            Err(NormalizeError::IpLiteralRejected)
        );
        assert_eq!(
            normalize_seed_domain("http://[::1]:8080/test"),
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
            normalize_seed_domain("https://localhost.localdomain/"),
            Err(NormalizeError::LocalhostRejected)
        );
        assert_eq!(
            normalize_seed_domain("http://sub.localhost.localdomain/"),
            Err(NormalizeError::LocalhostRejected)
        );
        assert!(matches!(
            normalize_seed_domain("https://example.com../"),
            Err(NormalizeError::InvalidDomainLabel(_))
        ));
        let redirect_url = normalize_seed_domain("foo.com/redirect?next=http://bar.com")
            .expect("scheme-less URL with :// in query should normalize");
        assert_eq!(redirect_url.seed_domain, "foo.com");
        assert_eq!(
            redirect_url.observed_url,
            "foo.com/redirect?next=http://bar.com"
        );
        assert_eq!(
            normalize_seed_domain("http://darkmarket777.onion/market"),
            Err(NormalizeError::OnionRejected)
        );
        let long_url = format!("https://{}.com/", "a".repeat(295));
        assert!(matches!(
            normalize_seed_domain(&long_url),
            Err(NormalizeError::UrlTooLong { .. })
        ));
        assert!(matches!(
            normalize_seed_domain("ftp://foo.com/bar"),
            Err(NormalizeError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            normalize_seed_domain("javascript:alert(1)"),
            Err(NormalizeError::UnsupportedScheme(_))
        ));
        assert!(matches!(
            normalize_seed_domain("https://nodot/"),
            Err(NormalizeError::InvalidDomainLabel(_))
        ));
    }

    #[test]
    fn psl_etld_plus_one_and_defacement_and_synthetic_flags() {
        let co_id = normalize_seed_domain("https://api.toto303.co.id/deposit/").unwrap();
        assert_eq!(co_id.seed_domain, "api.toto303.co.id");
        assert_eq!(co_id.etld_plus_one, "toto303.co.id");
        assert!(!co_id.is_defacement_suspect);

        let ac_id = normalize_seed_domain("https://sisipan.univ.ac.id/uploads/slot.html").unwrap();
        assert_eq!(ac_id.etld_plus_one, "univ.ac.id");
        assert!(ac_id.is_defacement_suspect);

        let go_id = normalize_seed_domain("https://dinas-contoh.go.id/berita").unwrap();
        assert_eq!(go_id.etld_plus_one, "dinas-contoh.go.id");
        assert!(go_id.is_defacement_suspect);

        let sch_id = normalize_seed_domain("https://sekolah-contoh.sch.id/promo").unwrap();
        assert_eq!(sch_id.etld_plus_one, "sekolah-contoh.sch.id");
        assert!(sch_id.is_defacement_suspect);

        let edu_ng = normalize_seed_domain("https://portal.univ.edu.ng/").unwrap();
        assert!(edu_ng.is_defacement_suspect);

        let stake_ac = normalize_seed_domain("https://stake.ac/").unwrap();
        assert!(!stake_ac.is_defacement_suspect);

        let ecl = normalize_seed_domain("https://eclbet.com.co/").unwrap();
        let nec = normalize_seed_domain("https://nectar.com.co/").unwrap();
        assert_eq!(ecl.etld_plus_one, "eclbet.com.co");
        assert_eq!(nec.etld_plus_one, "nectar.com.co");

        let r2 = normalize_seed_domain("https://pub-0e644d26.r2.dev/").unwrap();
        assert_eq!(r2.etld_plus_one, "pub-0e644d26.r2.dev");

        let pages = normalize_seed_domain("https://00-5fu.pages.dev/").unwrap();
        assert_eq!(pages.etld_plus_one, "00-5fu.pages.dev");

        let s3 = normalize_seed_domain("https://apk-depot.s3.ap-northeast-1.amazonaws.com/").unwrap();
        assert_eq!(s3.etld_plus_one, "apk-depot.s3.ap-northeast-1.amazonaws.com");

        let it1 = normalize_seed_domain("https://mas4d.it.com/").unwrap();
        let it2 = normalize_seed_domain("https://jago33.it.com/").unwrap();
        assert_eq!(it1.etld_plus_one, "mas4d.it.com");
        assert_eq!(it2.etld_plus_one, "jago33.it.com");

        let test_tld = normalize_seed_domain("https://slot-demo-99.test/promo").unwrap();
        assert!(test_tld.is_synthetic_tld);
        assert_eq!(test_tld.etld_plus_one, "slot-demo-99.test");

        let ex_tld = normalize_seed_domain("https://tight-cf.example/lobby").unwrap();
        assert!(ex_tld.is_synthetic_tld);
        assert_eq!(ex_tld.etld_plus_one, "tight-cf.example");
    }

    #[test]
    fn groups_sibling_subdomains_excluding_self() {
        let rows = vec![
            row_with_link("https://WWW.GacorMaxwin88.COM:8443/slot"),
            row_with_link("http://m.GacorMaxwin88.COM/login"),
            row_with_link("https://api.gacormaxwin88.com/"),
            row_with_link("https://other303.com/"),
        ];
        let normalized = normalize_rows(&rows);
        assert_eq!(
            normalized[0].sibling_subdomains,
            vec!["m.gacormaxwin88.com", "api.gacormaxwin88.com"]
        );
        assert_eq!(
            normalized[1].sibling_subdomains,
            vec!["gacormaxwin88.com", "api.gacormaxwin88.com"]
        );
        assert!(normalized[3].sibling_subdomains.is_empty());
    }
}
