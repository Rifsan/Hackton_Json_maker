use std::sync::Arc;

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::models::{CheckMode, FilteredRecord, MasterSubmission, SecurityTier};
use crate::osint::{
    OsintConfig, OsintObservation, apply_osint_to_submission, build_http_client, observe_target,
};
use crate::safety::merge_safety_flags;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierCounts {
    pub keamanan_ketat: usize,
    pub keamanan_sedang: usize,
    pub keamanan_lemah: usize,
}

impl TierCounts {
    pub fn increment(&mut self, tier: SecurityTier) {
        match tier {
            SecurityTier::KeamananKetat => self.keamanan_ketat += 1,
            SecurityTier::KeamananSedang => self.keamanan_sedang += 1,
            SecurityTier::KeamananLemah => self.keamanan_lemah += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.keamanan_ketat + self.keamanan_sedang + self.keamanan_lemah
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifiedRecord {
    pub index: usize,
    pub filtered: FilteredRecord,
    pub security_tier: SecurityTier,
    pub classification_reasons: Vec<String>,
    pub safety_flags: Vec<String>,
    pub osint_observation: Option<OsintObservation>,
    pub submission: MasterSubmission,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifiedBatch {
    pub mode: CheckMode,
    pub total_selected: usize,
    pub tier_counts: TierCounts,
    pub records: Vec<ClassifiedRecord>,
}

pub fn classify_offline_csv(record: &FilteredRecord) -> (SecurityTier, Vec<String>) {
    let raw = &record.record.raw;
    let observed_lower = record.record.observed_url.trim().to_ascii_lowercase();
    let verif = raw.tingkat_verifikasi.trim().to_ascii_lowercase();
    let audit = raw.status_audit.trim().to_ascii_lowercase();

    let mut reasons = vec!["Estimated from CSV audit posture (offline)".to_string()];

    if observed_lower.starts_with("http://") {
        reasons.push("Explicit plain HTTP (http://) scheme in observed_url".to_string());
        return (SecurityTier::KeamananLemah, reasons);
    }

    if verif == "mudah" || audit == "prioritas cek akhir" {
        reasons.push(format!(
            "CSV posture mudah/prioritas cek akhir (tingkat_verifikasi='{}', status_audit='{}')",
            raw.tingkat_verifikasi.trim(),
            raw.status_audit.trim()
        ));
        return (SecurityTier::KeamananLemah, reasons);
    }

    if verif == "susah" || audit == "tahan" {
        reasons.push(format!(
            "CSV posture susah/tahan (tingkat_verifikasi='{}', status_audit='{}')",
            raw.tingkat_verifikasi.trim(),
            raw.status_audit.trim()
        ));
        return (SecurityTier::KeamananKetat, reasons);
    }

    if verif == "sedang" || audit == "perlu uji buka" {
        reasons.push(format!(
            "CSV posture sedang/perlu uji buka (tingkat_verifikasi='{}', status_audit='{}')",
            raw.tingkat_verifikasi.trim(),
            raw.status_audit.trim()
        ));
        return (SecurityTier::KeamananSedang, reasons);
    }

    reasons.push(format!(
        "CSV posture default baseline (tingkat_verifikasi='{}', status_audit='{}')",
        raw.tingkat_verifikasi.trim(),
        raw.status_audit.trim()
    ));
    (SecurityTier::KeamananSedang, reasons)
}

pub fn classify_from_osint(
    record: &FilteredRecord,
    obs: &OsintObservation,
    hybrid: bool,
) -> (SecurityTier, Vec<String>) {
    let mut reasons: Vec<String> = Vec::new();
    let mut is_hard_weak = false;

    if obs.ssrf_blocked {
        is_hard_weak = true;
        reasons.push("SSRF guard blocked private/loopback/link-local resolved IP".to_string());
    }
    if obs.r4_blocked {
        is_hard_weak = true;
        reasons.push("Redirect target blocked by R4 safe passive path policy".to_string());
    }
    if obs.nxdomain {
        is_hard_weak = true;
        reasons.push("Domain resolved to NXDOMAIN (inactive/dead)".to_string());
    }
    if obs.is_parked {
        is_hard_weak = true;
        reasons.push("Domain detected as parked / for sale".to_string());
    }
    if obs.redirect_limit_reached {
        is_hard_weak = true;
        reasons.push("HTTP redirect loop exceeded maximum hops".to_string());
    }
    if let Some(status) = obs.http_status
        && matches!(status, 301 | 302 | 303 | 307 | 308)
        && !obs.errors.is_empty()
        && !is_hard_weak
    {
        is_hard_weak = true;
        reasons.push(format!(
            "HTTP redirect ({status}) failed before reaching destination: {}",
            obs.errors.join("; ")
        ));
    }
    if let Some(status) = obs.http_status
        && status >= 500
    {
        is_hard_weak = true;
        reasons.push(format!("Upstream returned HTTP error status {status}"));
    }
    if obs.http_status.is_some() && !obs.tls {
        is_hard_weak = true;
        reasons.push("Plain HTTP without TLS observed".to_string());
        if let Some(powered_by) = &obs.x_powered_by {
            reasons.push(format!("Leaky technology header x-powered-by: {powered_by}"));
        }
    }

    let (tier, used_csv_fallback) = if is_hard_weak {
        (SecurityTier::KeamananLemah, false)
    } else if obs.timed_out || obs.http_status.is_none() {
        if hybrid {
            let (csv_tier, csv_reasons) = classify_offline_csv(record);
            reasons.push(
                "Passive OSINT timed out or HTTP unavailable; falling back to CSV baseline"
                    .to_string(),
            );
            reasons.extend(csv_reasons);
            (csv_tier, true)
        } else if obs.timed_out {
            reasons.push(
                "Passive OSINT timed out within budget; security posture unverified".to_string(),
            );
            (SecurityTier::KeamananSedang, false)
        } else {
            if obs.errors.is_empty() {
                reasons.push("Passive HTTP observation unavailable".to_string());
            } else {
                reasons.push(format!(
                    "Passive OSINT error without HTTP observation: {}",
                    obs.errors.join("; ")
                ));
            }
            (SecurityTier::KeamananLemah, false)
        }
    } else if obs.detected_waf.is_some() && obs.has_hsts && obs.has_csp {
        let waf = obs.detected_waf.as_deref().unwrap_or("waf");
        reasons.push(format!("HTTPS active + WAF/CDN ({waf}) + HSTS + CSP"));
        (SecurityTier::KeamananKetat, false)
    } else {
        let mut missing = Vec::new();
        if obs.detected_waf.is_none() {
            missing.push("WAF/CDN");
        }
        if !obs.has_hsts {
            missing.push("HSTS");
        }
        if !obs.has_csp {
            missing.push("CSP");
        }
        reasons.push(format!(
            "HTTPS active without full WAF + HSTS + CSP combination (missing: {})",
            missing.join(", ")
        ));
        (SecurityTier::KeamananSedang, false)
    };

    if hybrid && !used_csv_fallback {
        let (csv_tier, _) = classify_offline_csv(record);
        let raw = &record.record.raw;
        reasons.push(format!(
            "CSV baseline: {csv_tier} (tingkat_verifikasi='{}', status_audit='{}')",
            raw.tingkat_verifikasi.trim(),
            raw.status_audit.trim()
        ));
    }

    if reasons.is_empty() {
        reasons.push(format!("Classified as {tier}"));
    }

    (tier, reasons)
}

pub fn classify_offline_batch(records: &[FilteredRecord]) -> ClassifiedBatch {
    let mut tier_counts = TierCounts::default();
    let mut classified = Vec::with_capacity(records.len());

    for rec in records {
        let (tier, reasons) = classify_offline_csv(rec);
        tier_counts.increment(tier);
        let submission = apply_osint_to_submission(rec, CheckMode::OfflineCsv, None, None);
        classified.push(ClassifiedRecord {
            index: rec.index,
            filtered: rec.clone(),
            security_tier: tier,
            classification_reasons: reasons,
            safety_flags: rec.record.safety_flags.clone(),
            osint_observation: None,
            submission,
        });
    }

    ClassifiedBatch {
        mode: CheckMode::OfflineCsv,
        total_selected: classified.len(),
        tier_counts,
        records: classified,
    }
}

pub async fn classify_records(
    records: &[FilteredRecord],
    mode: CheckMode,
    osint_config: &OsintConfig,
) -> ClassifiedBatch {
    if mode == CheckMode::OfflineCsv {
        return classify_offline_batch(records);
    }

    let hybrid = mode == CheckMode::Hybrid;
    let concurrency = osint_config.max_concurrency.max(1);
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let allowlist = Arc::new(osint_config.build_allowlist());
    let config = Arc::new(osint_config.clone());

    let client = match build_http_client(osint_config) {
        Ok(c) => Some(c),
        Err(err) => {
            let mut tier_counts = TierCounts::default();
            let mut out = Vec::with_capacity(records.len());
            for rec in records {
                let mut obs = OsintObservation {
                    seed_domain: rec.record.seed_domain.clone(),
                    errors: vec![format!("Failed to initialize HTTP client: {err}")],
                    ..OsintObservation::default()
                };
                let (tier, reasons) = classify_from_osint(rec, &obs, hybrid);
                tier_counts.increment(tier);
                let flags = merge_safety_flags(&rec.record.safety_flags, &obs.safety_flags);
                obs.safety_flags = flags.clone();
                let submission = apply_osint_to_submission(rec, mode, Some(&obs), None);
                out.push(ClassifiedRecord {
                    index: rec.index,
                    filtered: rec.clone(),
                    security_tier: tier,
                    classification_reasons: reasons,
                    safety_flags: flags,
                    osint_observation: Some(obs),
                    submission,
                });
            }
            return ClassifiedBatch {
                mode,
                total_selected: out.len(),
                tier_counts,
                records: out,
            };
        }
    };

    let client_ref = client.as_ref().expect("client initialized above");

    let mut classified: Vec<ClassifiedRecord> = stream::iter(records.iter().cloned())
        .map(|rec| {
            let cfg = Arc::clone(&config);
            let allow = Arc::clone(&allowlist);
            let sem = Arc::clone(&semaphore);
            async move {
                let obs = observe_target(client_ref, &cfg, &allow, &sem, &rec).await;
                let (tier, reasons) = classify_from_osint(&rec, &obs, hybrid);
                let flags = merge_safety_flags(&rec.record.safety_flags, &obs.safety_flags);
                let submission = apply_osint_to_submission(&rec, mode, Some(&obs), None);
                ClassifiedRecord {
                    index: rec.index,
                    filtered: rec,
                    security_tier: tier,
                    classification_reasons: reasons,
                    safety_flags: flags,
                    osint_observation: Some(obs),
                    submission,
                }
            }
        })
        .buffered(concurrency)
        .collect()
        .await;

    let mut tier_counts = TierCounts::default();
    for item in &mut classified {
        if let Some(obs) = &mut item.osint_observation {
            obs.safety_flags = item.safety_flags.clone();
        }
        tier_counts.increment(item.security_tier);
    }

    ClassifiedBatch {
        mode,
        total_selected: classified.len(),
        tier_counts,
        records: classified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{IntentBucket, NormalizedRecord, RawCsvRow};

    fn make_record(
        index: usize,
        domain: &str,
        observed_url: &str,
        verif: &str,
        audit: &str,
    ) -> FilteredRecord {
        FilteredRecord {
            index,
            intent_bucket: IntentBucket::JudolDirect,
            intent_reason: "test".to_string(),
            record: NormalizedRecord {
                raw: RawCsvRow {
                    row_number: index,
                    link: observed_url.to_string(),
                    bentuk_catat: domain.to_string(),
                    tingkat_verifikasi: verif.to_string(),
                    status_audit: audit.to_string(),
                    kategori_asal: "Judi Online (Judol)".to_string(),
                    sumber_data: "test".to_string(),
                    overlap_antrean_iqbal: "tidak".to_string(),
                    alasan: "test".to_string(),
                    prioritas_tindak_lanjut: "Uji".to_string(),
                },
                seed_domain: domain.to_string(),
                observed_url: observed_url.to_string(),
                etld_plus_one: Some(domain.to_string()),
                is_valid_seed_domain: true,
                is_synthetic_tld: false,
                is_defacement_suspect: false,
                is_non_clearnet: false,
                is_ip_or_localhost: false,
                is_missing_link: false,
                safety_flags: Vec::new(),
                sibling_subdomains: Vec::new(),
                normalization_warnings: Vec::new(),
            },
        }
    }

    #[test]
    fn offline_csv_follows_authoritative_posture_rules() {
        let plain_http = make_record(
            1,
            "http-site.com",
            "http://http-site.com/",
            "Susah",
            "Tahan",
        );
        let (t1, r1) = classify_offline_csv(&plain_http);
        assert_eq!(t1, SecurityTier::KeamananLemah);
        assert!(r1.contains(&"Estimated from CSV audit posture (offline)".to_string()));

        let mudah = make_record(
            2,
            "mudah-site.com",
            "https://mudah-site.com/",
            "Mudah",
            "Prioritas cek akhir",
        );
        let (t2, r2) = classify_offline_csv(&mudah);
        assert_eq!(t2, SecurityTier::KeamananLemah);
        assert!(r2.contains(&"Estimated from CSV audit posture (offline)".to_string()));

        let susah = make_record(
            3,
            "susah-site.com",
            "https://susah-site.com/",
            "Susah",
            "Tahan",
        );
        let (t3, r3) = classify_offline_csv(&susah);
        assert_eq!(t3, SecurityTier::KeamananKetat);
        assert!(r3.contains(&"Estimated from CSV audit posture (offline)".to_string()));

        let sedang = make_record(
            4,
            "sedang-site.com",
            "sedang-site.com/slot",
            "Sedang",
            "Perlu uji buka",
        );
        let (t4, r4) = classify_offline_csv(&sedang);
        assert_eq!(t4, SecurityTier::KeamananSedang);
        assert!(r4.contains(&"Estimated from CSV audit posture (offline)".to_string()));
    }
}
