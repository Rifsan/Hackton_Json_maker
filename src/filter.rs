use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::models::{
    FilterCounts, FilterOptions, FilterResult, FilteredRecord, IntentBucket, NormalizedRecord,
    RawCsvRow,
};
use crate::normalize::normalize_rows;

static DIRECT_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:judol|judi\s*online|slot\s*gacor|gacor|togel|sbobet|maxwin|pragmatic|kakek\s*zeus|domino\s*qq|bandar\s*togel|rtp\s*slot|link\s*alternatif|slot|toto|kasino|casino|poker|jackpot)\b",
    )
    .expect("direct word regex must compile")
});

static DIRECT_HOST_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:judol|gacor|togel|maxwin|sbobet)|(?:^|[^a-z])(?:slot|toto|casino|\d+bet|bet\d+)(?:$|[^a-z])",
    )
    .expect("direct host token regex must compile")
});

static POTENTIAL_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:rtp|4d|qq|bet|deposit|withdraw|wd|bonus\s*new\s*member)\b")
        .expect("potential word regex must compile")
});

const JUDOL_DIRECT_CATEGORIES: [&str; 10] = [
    "judi online (judol)",
    "dns dilaporkan oleh sumber",
    "indikasi promosi dari histori",
    "bukti terbatas dari histori",
    "kandidat dari masukan",
    "indikasi promosi dari referensi publik",
    "konten terkait dari histori",
    "perantara pengalihan dari histori",
    "judol",
    "judol_direct",
];

const JUDOL_POTENTIAL_CATEGORIES: [&str; 7] = [
    "tercantum di daftar publik",
    "perlu cek halaman spesifik",
    "indikasi promosi dari input",
    "live bola ilegal (ads judol & porno)",
    "merek tanpa domain",
    "judol_potential",
    "potential_judol",
];

const HISTORICAL_REMEDIATED_CATEGORIES: [&str; 6] = [
    "penindakan regulator",
    "liputan langsung dengan tanggapan pengelola",
    "konfirmasi pengelola",
    "tindak lanjut instansi atas aduan",
    "penindakan regulator pada layanan bersama",
    "aduan warga di arsip resmi",
];

fn extract_host_for_matching(raw_link: &str) -> String {
    if let Ok(norm) = crate::normalize::normalize_seed_domain(raw_link) {
        return norm.seed_domain;
    }
    let trimmed = raw_link.trim();
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let prefix = &trimmed[..idx];
        let is_scheme = !prefix.is_empty()
            && !prefix.contains(['/', '?', '#'])
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'.' || b == b'-');
        if is_scheme {
            &trimmed[idx + 3..]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    host.to_ascii_lowercase()
}

pub fn classify_intent(row: &RawCsvRow, include_remediated_history: bool) -> (IntentBucket, String) {
    let kat = row.kategori_asal.trim().to_ascii_lowercase();

    if kat == "merek tanpa domain" {
        return (
            IntentBucket::JudolPotential,
            "Kategori potensial: Merek tanpa domain (dikarantina)".to_string(),
        );
    }

    if JUDOL_DIRECT_CATEGORIES.contains(&kat.as_str()) {
        return (
            IntentBucket::JudolDirect,
            format!("Kategori langsung: {}", row.kategori_asal.trim()),
        );
    }

    if JUDOL_POTENTIAL_CATEGORIES.contains(&kat.as_str()) {
        return (
            IntentBucket::JudolPotential,
            format!("Kategori potensial: {}", row.kategori_asal.trim()),
        );
    }

    if HISTORICAL_REMEDIATED_CATEGORIES.contains(&kat.as_str()) {
        if include_remediated_history {
            return (
                IntentBucket::JudolPotential,
                format!(
                    "Histori/tindakan terdahulu disertakan via opsi: {}",
                    row.kategori_asal.trim()
                ),
            );
        }
        return (
            IntentBucket::Excluded,
            format!("Dikecualikan (histori/remediasi): {}", row.kategori_asal.trim()),
        );
    }

    // Explicit audit labels only: no inference of illegality from domain names.
    let category = kat.replace(['_', '-'], " ");
    let expanded_bucket = match category.as_str() {
        "phishing" | "penipuan" | "scam" | "penipuan/phishing" | "penipuan / phishing"
        | "hadiah scam" | "hadiah palsu" | "undian palsu" | "hadiah/undian palsu"
        | "investasi bodong" | "investasi mencurigakan" | "investasi ilegal" => Some(IntentBucket::Penipuan),
        "pinjol ilegal" | "pinjol" | "pinjol mencurigakan" | "pinjaman online ilegal"
        | "ilegal lain" => Some(IntentBucket::IlegalLain),
        _ => None,
    };
    if let Some(bucket) = expanded_bucket {
        return (bucket, format!("Label audit CSV (belum diverifikasi): {}", row.kategori_asal.trim()));
    }

    if !kat.is_empty() {
        const KNOWN_NON_JUDOL: [&str; 4] = [
            "pornografi (nsfw)",
            "streaming ilegal (live bola & bajakan)",
            "situs normal / resmi (benign)",
            "sumber dataset ribuan domain (github/blocklist)",
        ];
        if KNOWN_NON_JUDOL.contains(&kat.as_str()) {
            return (
                IntentBucket::Excluded,
                format!("Dikecualikan (non-judol eksplisit): {}", row.kategori_asal.trim()),
            );
        }
        const NEGATIVE_JUDOL_MARKERS: [&str; 12] = [
            "non-judol",
            "non judol",
            "non_judol",
            "non-judi",
            "non judi",
            "non_judi",
            "bukan jud",
            "tidak jud",
            "bebas jud",
            "anti jud",
            "anti-jud",
            "anti_jud",
        ];
        if NEGATIVE_JUDOL_MARKERS.iter().any(|marker| kat.contains(marker)) {
            return (
                IntentBucket::Excluded,
                format!("Dikecualikan (negasi judol): {}", row.kategori_asal.trim()),
            );
        }
        if kat.contains("judol") || kat.contains("judi") {
            return (
                IntentBucket::JudolDirect,
                format!("Kategori kustom judol: {}", row.kategori_asal.trim()),
            );
        }
        return (
            IntentBucket::Excluded,
            format!("Dikecualikan (kategori lain): {}", row.kategori_asal.trim()),
        );
    }

    // Fallback keyword detector ONLY when kategori_asal is missing/empty
    let extracted_host = extract_host_for_matching(&row.link);
    let host_text = if row.bentuk_catat.trim().is_empty() {
        extracted_host
    } else {
        format!(
            "{} {}",
            extracted_host,
            row.bentuk_catat.trim().to_ascii_lowercase()
        )
    };
    let combined_text = format!(
        "{} {} {}",
        row.link, row.bentuk_catat, row.alasan
    )
    .to_ascii_lowercase();

    if DIRECT_WORD_RE.is_match(&combined_text) || DIRECT_HOST_TOKEN_RE.is_match(&host_text) {
        return (
            IntentBucket::JudolDirect,
            "Deteksi kata kunci langsung (fallback tanpa kategori_asal)".to_string(),
        );
    }

    if POTENTIAL_WORD_RE.is_match(&combined_text) {
        return (
            IntentBucket::JudolPotential,
            "Deteksi kata kunci potensial (fallback tanpa kategori_asal)".to_string(),
        );
    }

    if row.link.trim().is_empty() {
        return (
            IntentBucket::JudolPotential,
            "Baris link kosong tanpa kategori (dikarantina)".to_string(),
        );
    }

    (
        IntentBucket::Excluded,
        "Tidak ada indikasi judol pada metadata/kata kunci".to_string(),
    )
}

pub fn filter_rows(rows: &[RawCsvRow], options: &FilterOptions) -> FilterResult {
    let normalized = normalize_rows(rows);
    filter_normalized(&normalized, options)
}

pub fn filter_normalized(normalized: &[NormalizedRecord], options: &FilterOptions) -> FilterResult {
    let effective_direct_only = options.effective_direct_only();
    let mut counts = FilterCounts {
        total_input: normalized.len(),
        ..FilterCounts::default()
    };

    let mut candidate_records: Vec<FilteredRecord> = Vec::new();
    let mut quarantined: Vec<FilteredRecord> = Vec::new();
    let mut seen_urls: HashSet<(String, String)> = HashSet::new();

    for rec in normalized {
        let (bucket, reason) = classify_intent(&rec.raw, options.include_remediated_history);
        match bucket {
            IntentBucket::JudolDirect => counts.judol_direct_total += 1,
            IntentBucket::JudolPotential => counts.judol_potential_total += 1,
            IntentBucket::Penipuan => counts.penipuan_total += 1,
            IntentBucket::IlegalLain => counts.ilegal_lain_total += 1,
            IntentBucket::Excluded => {
                counts.excluded_total += 1;
                continue;
            }
        }

        if rec.is_missing_link {
            counts.missing_link_quarantined += 1;
            quarantined.push(FilteredRecord {
                index: quarantined.len() + 1,
                intent_bucket: bucket,
                intent_reason: reason,
                record: rec.clone(),
            });
            continue;
        }

        if effective_direct_only && bucket == IntentBucket::JudolPotential {
            continue;
        }

        if !rec.is_valid_seed_domain || rec.is_non_clearnet || rec.is_ip_or_localhost {
            counts.invalid_rejected += 1;
            continue;
        }

        if rec.is_synthetic_tld && !options.include_synthetic {
            counts.synthetic_excluded += 1;
            continue;
        }

        let dedup_key = (
            rec.seed_domain.clone(),
            rec.observed_url.to_ascii_lowercase(),
        );
        if !seen_urls.insert(dedup_key) {
            counts.duplicate_excluded += 1;
            continue;
        }

        candidate_records.push(FilteredRecord {
            index: candidate_records.len() + 1,
            intent_bucket: bucket,
            intent_reason: reason,
            record: rec.clone(),
        });
    }

    // Recompute sibling_subdomains across selected candidate records so excluded/rejected hosts
    // never leak into klaster_operator.anggota.
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen_per_group: HashMap<String, HashSet<String>> = HashMap::new();
    for item in &candidate_records {
        if let Some(etld) = &item.record.etld_plus_one {
            let seen = seen_per_group.entry(etld.clone()).or_default();
            if seen.insert(item.record.seed_domain.clone()) {
                groups
                    .entry(etld.clone())
                    .or_default()
                    .push(item.record.seed_domain.clone());
            }
        }
    }
    for item in &mut candidate_records {
        item.record.sibling_subdomains.clear();
        if let Some(etld) = &item.record.etld_plus_one
            && let Some(members) = groups.get(etld)
        {
            for member in members {
                if member != &item.record.seed_domain {
                    item.record.sibling_subdomains.push(member.clone());
                }
            }
        }
    }

    counts.selected_total = candidate_records.len();

    FilterResult {
        records: candidate_records,
        quarantined,
        counts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(link: &str, kategori: &str, alasan: &str) -> RawCsvRow {
        RawCsvRow {
            row_number: 1,
            link: link.to_string(),
            bentuk_catat: String::new(),
            tingkat_verifikasi: "Sedang".to_string(),
            status_audit: "Perlu uji buka".to_string(),
            kategori_asal: kategori.to_string(),
            sumber_data: "test".to_string(),
            overlap_antrean_iqbal: "tidak".to_string(),
            alasan: alasan.to_string(),
            prioritas_tindak_lanjut: "Uji buka".to_string(),
        }
    }

    #[test]
    fn fallback_keywords_respect_word_boundaries_and_never_override_explicit_category() {
        let rows = vec![
            row("https://slotgacor88.com/", "", "Promo slot"),
            row("https://better-alphabet.org/beta", "", "Normal airport page"),
            row("https://casino-nsfw.com/", "Pornografi (NSFW)", "NSFW explicit category"),
            row("https://dup-target303.com/a", "Judi Online (Judol)", "first"),
            row("https://dup-target303.com/a", "Judi Online (Judol)", "duplicate"),
            row("http://darkmarket777.onion/market", "Judi Online (Judol)", "onion must always exclude"),
        ];

        let opts = FilterOptions {
            include_synthetic: true,
            ..FilterOptions::default()
        };
        let res = filter_rows(&rows, &opts);
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.records[0].record.seed_domain, "slotgacor88.com");
        assert_eq!(res.records[0].intent_bucket, IntentBucket::JudolDirect);
        assert_eq!(res.records[1].record.seed_domain, "dup-target303.com");
        assert_eq!(res.counts.duplicate_excluded, 1);
        assert_eq!(res.counts.invalid_rejected, 1); // .onion
        assert_eq!(res.counts.excluded_total, 2); // better-alphabet + Pornografi (NSFW)
    }

    #[test]
    fn direct_only_precedence_overrides_include_potential() {
        let rows = vec![
            row("https://direct303.com/", "Judi Online (Judol)", ""),
            row("https://potential303.com/", "Tercantum di daftar publik", ""),
        ];
        let opts = FilterOptions {
            direct_only: true,
            include_potential: true,
            ..FilterOptions::default()
        };
        let res = filter_rows(&rows, &opts);
        assert_eq!(res.records.len(), 1);
        assert_eq!(res.records[0].record.seed_domain, "direct303.com");

        let opts2 = FilterOptions {
            direct_only: false,
            include_potential: false,
            ..FilterOptions::default()
        };
        let res2 = filter_rows(&rows, &opts2);
        assert_eq!(res2.records.len(), 1);
        assert_eq!(res2.records[0].record.seed_domain, "direct303.com");
    }

    #[test]
    fn excludes_negative_custom_categories_and_keeps_positive_custom_categories() {
        for neg in [
            "Non-Judol",
            "non judol",
            "non_judol",
            "Bukan Judi Online",
            "Tidak Judi",
            "Bebas Judol",
            "Anti Judi",
            "Anti-Judol",
        ] {
            let r = row("https://normal-news.com/", neg, "");
            let (bucket, _) = classify_intent(&r, false);
            assert_eq!(bucket, IntentBucket::Excluded, "failed for {neg}");
        }

        for pos in ["Judi Online (Judol)", "Suspect Judol", "Indikasi Judi"] {
            let r = row("https://suspect.example.com/", pos, "");
            let (bucket, _) = classify_intent(&r, false);
            assert_eq!(bucket, IntentBucket::JudolDirect, "failed for {pos}");
        }
    }

    #[test]
    fn fallback_host_tokens_avoid_path_and_english_word_false_positives() {
        let excluded_urls = [
            "https://example.com/timeslot-booking",
            "https://docs.example.org/time-slots",
            "https://alphabet1.com/",
            "https://alphabet123.org/",
            "https://better-alphabet.org/beta",
            "https://airport.com/404",
        ];
        for url in excluded_urls {
            let r = row(url, "", "");
            let (bucket, _) = classify_intent(&r, false);
            assert_eq!(bucket, IntentBucket::Excluded, "false positive on {url}");
        }

        let direct_urls = [
            "https://slotgacor88.com/",
            "https://188bet.com/",
            "https://bet365.com/",
            "https://judol-win88.com/",
            "https://win888slot.com/",
            "https://toto88.net/",
        ];
        for url in direct_urls {
            let r = row(url, "", "");
            let (bucket, _) = classify_intent(&r, false);
            assert_eq!(bucket, IntentBucket::JudolDirect, "missed direct URL {url}");
        }

        let explicit_nsfw = row("https://casino-nsfw.com/", "Pornografi (NSFW)", "");
        assert_eq!(
            classify_intent(&explicit_nsfw, false).0,
            IntentBucket::Excluded
        );
    }
}
