use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ITEM_CODES_JSON;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckMode {
    OfflineCsv,
    PassiveOsint,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    KeamananKetat,
    KeamananSedang,
    KeamananLemah,
}

impl SecurityTier {
    pub fn as_dir_name(&self) -> &'static str {
        match self {
            Self::KeamananKetat => "keamanan_ketat",
            Self::KeamananSedang => "keamanan_sedang",
            Self::KeamananLemah => "keamanan_lemah",
        }
    }
}

impl std::fmt::Display for SecurityTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_dir_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentBucket {
    JudolDirect,
    JudolPotential,
    Penipuan,
    IlegalLain,
    Excluded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionSpec {
    All,
    Count(usize),
    Range { start: usize, end: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvSchemaMode {
    RifsanFull,
    FlexibleAlias,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCsvRow {
    pub row_number: usize,
    pub link: String,
    pub bentuk_catat: String,
    pub tingkat_verifikasi: String,
    pub status_audit: String,
    pub kategori_asal: String,
    pub sumber_data: String,
    pub overlap_antrean_iqbal: String,
    pub alasan: String,
    pub prioritas_tindak_lanjut: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestionSummary {
    pub source: String,
    pub total_rows: usize,
    pub empty_link_rows: usize,
    pub quarantined_empty_link: usize,
    pub duplicate_link_rows: usize,
    pub schema_mode: CsvSchemaMode,
    pub detected_headers: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestedCsv {
    pub rows: Vec<RawCsvRow>,
    pub summary: IngestionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedRecord {
    pub raw: RawCsvRow,
    pub seed_domain: String,
    pub observed_url: String,
    pub etld_plus_one: Option<String>,
    pub is_valid_seed_domain: bool,
    pub is_synthetic_tld: bool,
    pub is_defacement_suspect: bool,
    pub is_non_clearnet: bool,
    pub is_ip_or_localhost: bool,
    pub is_missing_link: bool,
    pub safety_flags: Vec<String>,
    pub sibling_subdomains: Vec<String>,
    pub normalization_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterOptions {
    pub direct_only: bool,
    pub include_potential: bool,
    pub include_synthetic: bool,
    /// Reserved UI visibility toggle for quarantined empty-link rows (e.g. `Merek tanpa domain`).
    /// Empty-link rows are always quarantined out of exportable `records` and placed in `quarantined`
    /// so invalid empty `seed_domain` entries never leak into submission JSON exports.
    pub include_missing_link: bool,
    pub include_remediated_history: bool,
}

impl Default for FilterOptions {
    fn default() -> Self {
        Self {
            direct_only: false,
            include_potential: true,
            include_synthetic: false,
            include_missing_link: false,
            include_remediated_history: false,
        }
    }
}

impl FilterOptions {
    pub fn effective_direct_only(&self) -> bool {
        self.direct_only || !self.include_potential
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteredRecord {
    pub index: usize,
    pub intent_bucket: IntentBucket,
    pub intent_reason: String,
    pub record: NormalizedRecord,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterCounts {
    pub total_input: usize,
    pub judol_direct_total: usize,
    pub judol_potential_total: usize,
    pub penipuan_total: usize,
    pub ilegal_lain_total: usize,
    pub excluded_total: usize,
    pub synthetic_excluded: usize,
    pub missing_link_quarantined: usize,
    pub invalid_rejected: usize,
    pub duplicate_excluded: usize,
    pub selected_total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterResult {
    pub records: Vec<FilteredRecord>,
    pub quarantined: Vec<FilteredRecord>,
    pub counts: FilterCounts,
}

// ---------------------------------------------------------------------------
// Hackathon 303 MasterSubmission Schema (100% parity with master-submission-template.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MasterSubmission {
    pub _schema_info: SchemaInfo,
    pub internal_tracking: InternalTracking,
    pub claims_json: ClaimsJson,
    pub dossier_data: DossierData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SchemaInfo {
    pub description: String,
    pub handbook_version: String,
    pub safety_note: String,
}

impl Default for SchemaInfo {
    fn default() -> Self {
        Self {
            description: "Template master lengkap untuk web pendataan Hackathon 303 (kosong/null by default, siap diisi per kasus).".to_string(),
            handbook_version: "1.0".to_string(),
            safety_note: "Gunakan hanya untuk pendataan OSINT/bukti publik dan laporan abuse resmi; tidak untuk serangan destruktif atau peretasan tanpa otorisasi.".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalTracking {
    pub id: String,
    pub nama_situs: String,
    pub observed_url: String,
    pub status_internal: String,
    pub assigned_to: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl Default for InternalTracking {
    fn default() -> Self {
        Self {
            id: String::new(),
            nama_situs: String::new(),
            observed_url: String::new(),
            status_internal: "draft_baru".to_string(),
            assigned_to: String::new(),
            created_at: None,
            updated_at: None,
        }
    }
}

fn default_evidence_page() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimItem {
    pub item_code: String,
    #[serde(default = "default_evidence_page")]
    pub evidence_page: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClaimsJson {
    pub submission_id: String,
    pub team: String,
    pub seed_domain: String,
    pub category_claim: String,
    pub found_at: Option<String>,
    pub claims: Vec<ClaimItem>,
    pub cluster_claim: Vec<String>,
    pub tools_used: Vec<String>,
    pub ai_used: Vec<String>,
    pub contact: String,
}

impl Default for ClaimsJson {
    fn default() -> Self {
        Self {
            submission_id: String::new(),
            team: String::new(),
            seed_domain: String::new(),
            category_claim: "judol".to_string(),
            found_at: None,
            claims: Vec::new(),
            cluster_claim: Vec::new(),
            tools_used: Vec::new(),
            ai_used: Vec::new(),
            contact: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DossierData {
    pub sampul: Sampul,
    pub bukti_aktif: BuktiAktif,
    pub elemen_judol: ElemenJudol,
    pub klaster_operator: KlasterOperator,
    pub instrumen_pembayaran: InstrumenPembayaran,
    pub iklan_dan_pelacak: IklanDanPelacak,
    pub klaim_legal: KlaimLegal,
    pub akses_lebih_dalam_dan_info_sensitif: AksesLebihDalamDanInfoSensitif,
    pub tindakan_dan_status_down: TindakanDanStatusDown,
    pub penutup: Penutup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sampul {
    pub waktu_submit: Option<String>,
    pub klaster_id: String,
    pub klasifikasi_data: String,
    pub ringkasan: String,
    pub pernyataan_integritas: PernyataanIntegritas,
}

impl Default for Sampul {
    fn default() -> Self {
        Self {
            waktu_submit: None,
            klaster_id: String::new(),
            klasifikasi_data: "Publik".to_string(),
            ringkasan: String::new(),
            pernyataan_integritas: PernyataanIntegritas::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PernyataanIntegritas {
    pub bukti_apa_adanya: bool,
    pub screenshot_tidak_diedit: bool,
    pub ai_metode_ringkas: String,
}

impl Default for PernyataanIntegritas {
    fn default() -> Self {
        Self {
            bukti_apa_adanya: true,
            screenshot_tidak_diedit: true,
            ai_metode_ringkas: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ScreenshotUtama {
    pub file_path: Option<String>,
    pub url_terlihat: String,
    pub timestamp_wib: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BuktiAktif {
    pub http_status: Option<u16>,
    pub http_headers_ringkas: String,
    pub ip_publik: Vec<String>,
    pub asn: String,
    pub registrar: String,
    pub nameservers: Vec<String>,
    pub whois_created_at: Option<String>,
    pub whois_updated_at: Option<String>,
    pub origin_ip_terdeteksi: Option<String>,
    pub urlscan_permalink: Option<String>,
    pub screenshot_utama: ScreenshotUtama,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElemenJudol {
    pub kata_kunci_promosi: Vec<String>,
    pub halaman_rtp: Option<String>,
    pub provider_game: Vec<Value>,
    pub halaman_deposit_wd: Option<String>,
    pub pasaran_togel: Vec<String>,
    pub minimal_deposit_idr: Option<Value>,
    pub minimal_withdraw_idr: Option<Value>,
    pub jam_operasional: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct KlasterAnggota {
    pub domain: String,
    pub catatan: String,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl KlasterAnggota {
    pub fn new(domain: impl Into<String>, catatan: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            catatan: catatan.into(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KlasterOperator {
    pub anggota: Vec<KlasterAnggota>,
    pub san_sertifikat: Vec<String>,
    pub ns_pair: Vec<String>,
    pub origin_ip_bersama: Option<String>,
    pub apk_package_name: Option<String>,
    pub apk_cert_sha256: Option<String>,
    pub peringatan_metodologis: String,
    pub screenshot_link_alternatif: Option<String>,
}

impl Default for KlasterOperator {
    fn default() -> Self {
        Self {
            anggota: Vec::new(),
            san_sertifikat: Vec::new(),
            ns_pair: Vec::new(),
            origin_ip_bersama: None,
            apk_package_name: None,
            apk_cert_sha256: None,
            peringatan_metodologis: "NS pair dan IP bersama adalah sinyal lemah; klaster wajib memakai >=2 kelas sinyal independen.".to_string(),
            screenshot_link_alternatif: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstrumenPembayaran {
    pub bank: Vec<Value>,
    pub ewallet: Vec<Value>,
    pub qris: Vec<Value>,
    pub virtual_account: Vec<Value>,
    pub payment_gateway_teridentifikasi: Option<String>,
    pub minimal_deposit_idr: Option<Value>,
    pub mata_uang: String,
    pub screenshot_deposit: Option<String>,
}

impl Default for InstrumenPembayaran {
    fn default() -> Self {
        Self {
            bank: Vec::new(),
            ewallet: Vec::new(),
            qris: Vec::new(),
            virtual_account: Vec::new(),
            payment_gateway_teridentifikasi: None,
            minimal_deposit_idr: None,
            mata_uang: "IDR".to_string(),
            screenshot_deposit: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IklanDanPelacak {
    pub google_analytics_id: Option<String>,
    pub google_tag_manager_id: Option<String>,
    pub google_adsense_id: Option<String>,
    pub meta_pixel_id: Option<String>,
    pub affiliate_params: Vec<Value>,
    pub redirect_chain: Vec<Value>,
    pub screenshot_network: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct KlaimLegal {
    pub klaim_lisensi: Option<String>,
    pub badge_tercantum: Vec<Value>,
    pub halaman_tos: Option<String>,
    pub entitas_tercantum: Option<String>,
    pub ketidaksesuaian: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepHttpFinding {
    pub status_http: Option<u16>,
    pub url: Option<String>,
    pub ringkasan: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepGitFinding {
    pub status_http: Option<u16>,
    pub url: Option<String>,
    pub remote_atau_head: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepLogFinding {
    pub status_http: Option<u16>,
    pub url: Option<String>,
    pub cuplikan_log: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepEnvFinding {
    pub status_http: Option<u16>,
    pub url: Option<String>,
    pub variabel_terbaca: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepSqlFinding {
    pub status_http: Option<u16>,
    pub url: Option<String>,
    pub nama_berkas: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepSourceFinding {
    pub arsip_hash_sha256: Option<String>,
    pub ringkasan: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepDataFinding {
    pub tabel_terbaca: Vec<Value>,
    pub ringkasan: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeepWriteFinding {
    pub terbukti: bool,
    pub before_after_note: Option<String>,
    pub sudah_dikembalikan: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InformasiSensitifTerekspos {
    pub catatan_kepatuhan: String,
    pub variabel_atau_kredensial_terbaca: Vec<Value>,
    pub temuan_lainnya: Vec<Value>,
}

impl Default for InformasiSensitifTerekspos {
    fn default() -> Self {
        Self {
            catatan_kepatuhan: "Bagian 12 & 9.2 #11: jangan unggah NIK/HP korban ke grup atau dossier di luar bukti sah yang terpampang di target.".to_string(),
            variabel_atau_kredensial_terbaca: Vec::new(),
            temuan_lainnya: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AksesLebihDalamDanInfoSensitif {
    pub deep_dirlist: DeepHttpFinding,
    pub deep_sourcemap: DeepHttpFinding,
    pub deep_git: DeepGitFinding,
    pub deep_log: DeepLogFinding,
    pub deep_env: DeepEnvFinding,
    pub deep_pma: DeepHttpFinding,
    pub deep_sql: DeepSqlFinding,
    pub deep_source: DeepSourceFinding,
    pub deep_data: DeepDataFinding,
    pub deep_write: DeepWriteFinding,
    pub informasi_sensitif_terekspos: InformasiSensitifTerekspos,
    pub screenshot_bukti: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StatusEfekBaseline {
    pub safe_browsing: Option<String>,
    pub indeks_google_count: Option<Value>,
    pub dns_status: Option<String>,
    pub play_store_status: Option<String>,
    pub dicatat_pada: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StatusEfekSetelahTindakan {
    pub is_down_atau_nxdomain: bool,
    pub http_status_terakhir: Option<u16>,
    pub dns_terakhir: Option<String>,
    pub diblokir_jejaring_id: bool,
    pub iklan_atau_app_dicabut: bool,
    pub dicek_pada: Option<String>,
    pub bukti_down_atau_blokir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TindakanDanStatusDown {
    pub laporan_dikirim: Vec<Value>,
    pub status_efek_baseline: StatusEfekBaseline,
    pub status_efek_setelah_tindakan: StatusEfekSetelahTindakan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Penutup {
    pub pekerjaan_belum_dilakukan: Vec<String>,
    pub pernyataan_penutup: String,
}

// ---------------------------------------------------------------------------
// Item Code Catalog (assets/item-codes.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemCodeCatalog {
    pub handbook_version: String,
    pub rules_summary: RulesSummary,
    pub items: Vec<ItemCodeEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulesSummary {
    pub submit_window_wib: String,
    pub cooldown_minutes: u32,
    pub full_point_submission_limit: u32,
    pub over_limit_multiplier: f64,
    pub cluster_point_cap: u32,
    pub full_point_cluster_limit: u32,
    pub duplicate_cluster_confirmation_ratio: f64,
    pub duplicate_cluster_max_points: u32,
    pub max_pdf_mb: u32,
    pub pdf_requires_text_layer: bool,
    pub found_at_max_age_hours: u32,
    pub allowed_categories: Vec<String>,
    pub required_ai_model: String,
    pub required_ai_endpoint: String,
    pub ai_rate_limit_rpm: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCodeEntry {
    pub item_code: String,
    pub group: String,
    pub points: u32,
    pub class: String,
    pub criteria: String,
}

impl ItemCodeCatalog {
    pub fn from_embedded() -> Result<Self, serde_json::Error> {
        serde_json::from_str(ITEM_CODES_JSON)
    }

    pub fn find(&self, code: &str) -> Option<&ItemCodeEntry> {
        self.items.iter().find(|entry| entry.item_code == code)
    }

    pub fn is_allowed_category(&self, category: &str) -> bool {
        self.rules_summary
            .allowed_categories
            .iter()
            .any(|allowed| allowed == category)
    }
}
