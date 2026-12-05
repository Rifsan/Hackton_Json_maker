use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use hackathon_303_app::DEFAULT_CSV_PATH;
use hackathon_303_app::classifier::{classify_offline_batch, classify_records};
use hackathon_303_app::csv_ingest::load_default_csv;
use hackathon_303_app::filter::filter_rows;
use hackathon_303_app::models::{
    CheckMode, FilterOptions, FilteredRecord, IntentBucket, ItemCodeCatalog, NormalizedRecord,
    RawCsvRow, SecurityTier,
};
use hackathon_303_app::osint::OsintConfig;
use hackathon_303_app::safety::{validate_outbound_url, validate_r4_submission};
use url::Url;

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    query: String,
}

#[derive(Clone, Default)]
struct MockState {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockState {
    fn record(&self, method: &Method, path: &str, query: Option<&str>) {
        let mut guard = self.requests.lock().unwrap();
        guard.push(RecordedRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: query.unwrap_or("").to_string(),
        });
    }

    fn snapshot(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.requests.lock().unwrap().clear();
    }
}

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
                alasan: "Slot gacor".to_string(),
                prioritas_tindak_lanjut: "Uji".to_string(),
            },
            seed_domain: domain.to_string(),
            observed_url: observed_url.to_string(),
            etld_plus_one: Some(domain.to_string()),
            is_valid_seed_domain: true,
            is_synthetic_tld: domain.ends_with(".example") || domain.ends_with(".test"),
            is_defacement_suspect: domain.ends_with(".ac.id"),
            is_non_clearnet: false,
            is_ip_or_localhost: false,
            is_missing_link: false,
            safety_flags: Vec::new(),
            sibling_subdomains: Vec::new(),
            normalization_warnings: Vec::new(),
        },
    }
}

async fn mock_doh(
    State(state): State<MockState>,
    method: Method,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let q_str = format!(
        "name={}&type={}",
        params.get("name").cloned().unwrap_or_default(),
        params.get("type").cloned().unwrap_or_default()
    );
    state.record(&method, "/dns-query", Some(&q_str));

    let name = params
        .get("name")
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let rtype = params
        .get("type")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "A".to_string());

    if name == "badjson-doh.example" {
        return (
            StatusCode::OK,
            [("content-type", "application/dns-json")],
            "{not valid json",
        )
            .into_response();
    }

    if name == "dead-nxdomain.us" || name == "rtpmpomm.us" {
        return (
            StatusCode::OK,
            [("content-type", "application/dns-json")],
            serde_json::to_string(&json!({
                "Status": 3,
                "Answer": []
            }))
            .unwrap(),
        )
            .into_response();
    }

    let mut answers: Vec<Value> = Vec::new();
    match (name.as_str(), rtype.as_str()) {
        ("ketat-target303.com" | "tight-cf.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "172.67.182.126"}));
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "104.21.56.88"}));
        }
        ("ketat-target303.com" | "tight-cf.example", "NS") => {
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "eva.ns.cloudflare.com."}));
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "noel.ns.cloudflare.com."}));
        }
        ("ketat-target303.com" | "tight-cf.example", "TXT") => {
            answers.push(json!({"name": format!("{name}."), "type": 16, "data": "\"v=spf1 ~all\""}));
        }
        ("sedang-target303.com" | "medium-direct.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "104.207.79.40"}));
        }
        ("sedang-target303.com" | "medium-direct.example", "NS") => {
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "dns1.namecheaphosting.com."}));
        }
        ("weak-target303.com" | "weak-http.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "203.0.113.55"}));
        }
        ("weak-target303.com" | "weak-http.example", "NS") => {
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "ns1.weakhost.net."}));
        }
        ("parked-slot.cfd", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "157.90.33.73"}));
        }
        ("parked-slot.cfd", "NS") => {
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "ns1.park-my-domain.net."}));
        }
        ("err500-target.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "203.0.113.77"}));
        }
        ("slow-target.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "203.0.113.88"}));
        }
        ("loop-redirect.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "203.0.113.99"}));
        }
        ("rebind-private.example", "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "10.0.0.1"}));
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "169.254.169.254"}));
        }
        ("aaaa-rebind.example", "AAAA") => {
            answers.push(json!({"name": format!("{name}."), "type": 28, "data": "::ffff:127.0.0.1"}));
        }
        (_, "A") => {
            answers.push(json!({"name": format!("{name}."), "type": 1, "data": "198.51.100.42"}));
        }
        (_, "NS") => {
            answers.push(json!({"name": format!("{name}."), "type": 2, "data": "ns1.generic-dns.example."}));
        }
        _ => {}
    }

    (
        StatusCode::OK,
        [("content-type", "application/dns-json")],
        serde_json::to_string(&json!({
            "Status": 0,
            "Answer": answers
        }))
        .unwrap(),
    )
        .into_response()
}

async fn mock_rdap(
    State(state): State<MockState>,
    method: Method,
    AxumPath(domain): AxumPath<String>,
) -> Response {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    state.record(&method, &format!("/rdap/domain/{clean}"), None);

    if clean == "badjson-doh.example" {
        return (
            StatusCode::OK,
            [("content-type", "application/rdap+json")],
            "{broken-rdap",
        )
            .into_response();
    }

    if clean == "dead-nxdomain.us" || clean == "rtpmpomm.us" {
        return (
            StatusCode::NOT_FOUND,
            [("content-type", "application/rdap+json")],
            serde_json::to_string(&json!({
                "errorCode": 404,
                "title": "Domain not found"
            }))
            .unwrap(),
        )
            .into_response();
    }

    let registrar = match clean.as_str() {
        "ketat-target303.com" | "tight-cf.example" | "sedang-target303.com" => "NameCheap, Inc.",
        "weak-target303.com" | "weak-http.example" => "Hostinger Operations, UAB",
        "parked-slot.cfd" => "Dynadot Inc",
        _ => "Generic Mock Registrar Inc.",
    };

    (
        StatusCode::OK,
        [("content-type", "application/rdap+json")],
        serde_json::to_string(&json!({
            "objectClassName": "domain",
            "ldhName": clean,
            "events": [
                {"eventAction": "registration", "eventDate": "2021-05-10T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2025-11-01T00:00:00Z"}
            ],
            "nameservers": [
                {"objectClassName": "nameserver", "ldhName": "ns1.mock.example"}
            ],
            "entities": [
                {
                    "objectClassName": "entity",
                    "roles": ["registrar"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", registrar]
                        ]
                    ]
                }
            ]
        }))
        .unwrap(),
    )
        .into_response()
}

async fn mock_target(
    State(state): State<MockState>,
    method: Method,
    AxumPath(rest): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let trimmed = rest.trim_start_matches('/');
    let domain = trimmed.split('/').next().unwrap_or("").to_ascii_lowercase();
    let subpath = trimmed
        .find('/')
        .map(|i| &trimmed[i..])
        .unwrap_or("/");
    let path_logged = format!("/target/{trimmed}");
    let query_logged = params
        .get("hop")
        .map(|h| format!("hop={h}"))
        .unwrap_or_default();
    state.record(&method, &path_logged, Some(&query_logged));

    if method != Method::GET && method != Method::HEAD {
        return (StatusCode::METHOD_NOT_ALLOWED, "R4 Violation").into_response();
    }

    if subpath.contains(".env") {
        return (StatusCode::OK, "SECRET_KEY=should_never_fetch").into_response();
    }

    match domain.as_str() {
        "ketat-target303.com" | "tight-cf.example" => {
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("cloudflare"));
            headers.insert("cf-ray", HeaderValue::from_static("8f1a2b3c4d5e-SIN"));
            headers.insert(
                "strict-transport-security",
                HeaderValue::from_static("max-age=31536000; includeSubDomains"),
            );
            headers.insert(
                "content-security-policy",
                HeaderValue::from_static("default-src 'self'"),
            );
            headers.insert("x-frame-options", HeaderValue::from_static("SAMEORIGIN"));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            (
                StatusCode::OK,
                headers,
                "<html><head><title>Tight Slot Portal</title></head><body><h1>Slot Gacor</h1></body></html>",
            )
                .into_response()
        }
        "sedang-target303.com" | "medium-direct.example" => {
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("nginx/1.24.0"));
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            (
                StatusCode::OK,
                headers,
                "<html><head><title>Medium Direct</title></head><body>Daftar Slot</body></html>",
            )
                .into_response()
        }
        "weak-target303.com" | "weak-http.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "server",
                HeaderValue::from_static("Apache/2.4.41 (Ubuntu)"),
            );
            headers.insert("x-powered-by", HeaderValue::from_static("PHP/7.4.33"));
            headers.insert("x-mock-tls", HeaderValue::from_static("false"));
            (
                StatusCode::OK,
                headers,
                "<html><head><title>Weak Slot</title></head><body>Slot Gacor RTP QRIS</body></html>",
            )
                .into_response()
        }
        "parked-slot.cfd" => {
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("ParkingServer/1.0"));
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            (
                StatusCode::OK,
                headers,
                "<html><head><title>Domain Parked</title></head><body>This domain is for sale - parked by ns1.park-my-domain.net</body></html>",
            )
                .into_response()
        }
        "err500-target.example" => {
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("nginx"));
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            (StatusCode::INTERNAL_SERVER_ERROR, headers, "Internal Server Error").into_response()
        }
        "slow-target.example" => {
            tokio::time::sleep(std::time::Duration::from_millis(8000)).await;
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("nginx"));
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            (StatusCode::OK, headers, "<html><body>Slow</body></html>").into_response()
        }
        "loop-redirect.example" => {
            let hop: usize = params
                .get("hop")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(1);
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("nginx"));
            headers.insert(
                "location",
                HeaderValue::from_str(&format!("/target/loop-redirect.example/?hop={}", hop + 1))
                    .unwrap(),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-ssrf.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("http://169.254.169.254/latest/meta-data"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-admin.example" => {
            let mut headers = HeaderMap::new();
            headers.insert("location", HeaderValue::from_static("/admin"));
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-forbidden.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("/target/redirect-forbidden.example/.env"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-encoded-admin.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("/target/redirect-encoded-admin.example/%61dmin"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-encoded-env.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("/target/redirect-encoded-env.example/%2eenv"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-double-encoded-admin.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static(
                    "/target/redirect-double-encoded-admin.example/%2561dmin",
                ),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-to-doh.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("/dns-query?name=evil.com&type=A"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "redirect-to-rdap.example" => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_static("/rdap/domain/ketat-target303.com"),
            );
            (StatusCode::FOUND, headers, "").into_response()
        }
        "nonutf8-oversized.example" => {
            let mut bytes = Vec::from(
                b"<html><head><title>Tracker\xFF\xFEPage</title><script>gtag('config','G-TEST123456');/*GTM-XYZ789*//*ca-pub-1234567890123456*/fbq('init','998877665544');</script></head><body>slot gacor maxwin ".as_slice(),
            );
            bytes.resize(350_000, b'A');
            Response::builder()
                .status(StatusCode::OK)
                .header("server", "nginx/1.24.0")
                .header("x-mock-tls", "true")
                .body(Body::from(bytes))
                .unwrap()
        }
        _ => {
            let mut headers = HeaderMap::new();
            headers.insert("server", HeaderValue::from_static("nginx/1.24.0"));
            headers.insert("x-mock-tls", HeaderValue::from_static("true"));
            (
                StatusCode::OK,
                headers,
                format!("<html><head><title>{domain}</title></head><body>OK</body></html>"),
            )
                .into_response()
        }
    }
}

async fn mock_admin_trap(State(state): State<MockState>, method: Method) -> Response {
    state.record(&method, "/admin", None);
    (StatusCode::OK, "ADMIN TRAP HIT").into_response()
}

async fn start_mock_server() -> (String, MockState, tokio::task::JoinHandle<()>) {
    let state = MockState::default();
    let app = Router::new()
        .route("/dns-query", get(mock_doh))
        .route("/rdap/domain/{domain}", get(mock_rdap))
        .route("/target/{*rest}", any(mock_target))
        .route("/admin", any(mock_admin_trap))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://127.0.0.1:{port}"), state, handle)
}

fn mock_config(base: &str) -> OsintConfig {
    OsintConfig::with_mock_endpoints(
        Some(format!("{base}/dns-query")),
        Some(format!("{base}/rdap/domain")),
        Some(format!("{base}/target")),
    )
}

fn assert_r4_clean(reqs: &[RecordedRequest]) {
    const FORBIDDEN: [&str; 8] = [
        "/.env",
        "/.git",
        "/wp-admin",
        "/wp-login",
        "/admin",
        "/phpmyadmin",
        "/api/delete",
        "/shell",
    ];
    for r in reqs {
        assert!(
            r.method == "GET" || r.method == "HEAD",
            "R4 violation: method {}",
            r.method
        );
        let low = r.path.to_ascii_lowercase();
        for f in FORBIDDEN {
            assert!(!low.contains(f), "R4 violation: forbidden path {}", r.path);
        }
    }
}

#[tokio::test]
async fn m2_01_offline_csv_authoritative_rules_and_zero_network_io() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let records = vec![
        make_record(1, "http-susah.com", "http://http-susah.com/", "Susah", "Tahan"),
        make_record(
            2,
            "mudah-site.com",
            "https://mudah-site.com/",
            "Mudah",
            "Prioritas cek akhir",
        ),
        make_record(3, "susah-site.com", "https://susah-site.com/", "Susah", "Tahan"),
        make_record(
            4,
            "sedang-site.com",
            "sedang-site.com/slot",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(5, "other-site.com", "https://other-site.com/", "", ""),
    ];

    let batch = classify_records(&records, CheckMode::OfflineCsv, &cfg).await;
    assert_eq!(state.snapshot().len(), 0, "OfflineCsv must make 0 network requests");
    assert_eq!(batch.total_selected, 5);
    assert_eq!(batch.tier_counts.keamanan_lemah, 2);
    assert_eq!(batch.tier_counts.keamanan_ketat, 1);
    assert_eq!(batch.tier_counts.keamanan_sedang, 2);
    assert_eq!(
        batch.tier_counts.total(),
        batch.total_selected
    );

    assert_eq!(batch.records[0].security_tier, SecurityTier::KeamananLemah);
    assert_eq!(batch.records[1].security_tier, SecurityTier::KeamananLemah);
    assert_eq!(batch.records[2].security_tier, SecurityTier::KeamananKetat);
    assert_eq!(batch.records[3].security_tier, SecurityTier::KeamananSedang);
    assert_eq!(batch.records[4].security_tier, SecurityTier::KeamananSedang);

    let catalog = ItemCodeCatalog::from_embedded().unwrap();
    for item in &batch.records {
        assert!(item
            .classification_reasons
            .contains(&"Estimated from CSV audit posture (offline)".to_string()));
        assert_eq!(item.submission.claims_json.found_at, None);
        assert_eq!(item.submission.claims_json.tools_used, vec!["csv_audit_import"]);
        assert!(item.osint_observation.is_none());
        assert!(
            !item
                .submission
                .dossier_data
                .akses_lebih_dalam_dan_info_sensitif
                .deep_write
                .terbukti
        );
        assert!(validate_r4_submission(&item.submission, &catalog).is_empty());
    }

    // Verify real audit-data-rifsan.csv produces non-zero counts in all 3 tiers offline
    if std::path::Path::new(DEFAULT_CSV_PATH).is_file() {
        let ingested = load_default_csv().unwrap();
        let filtered = filter_rows(&ingested.rows, &FilterOptions::default());
        let offline = classify_offline_batch(&filtered.records);
        assert_eq!(offline.total_selected, 1619);
        assert!(offline.tier_counts.keamanan_ketat > 0);
        assert!(offline.tier_counts.keamanan_sedang > 0);
        assert!(offline.tier_counts.keamanan_lemah > 0);
        assert_eq!(offline.tier_counts.total(), offline.total_selected);
    }

    handle.abort();
}

#[tokio::test]
async fn m2_02_passive_osint_tiers_and_bukti_aktif_and_r4() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let records = vec![
        // Note: CSV says Mudah, but live OSINT sees Cloudflare + HSTS + CSP -> KeamananKetat
        make_record(
            1,
            "ketat-target303.com",
            "https://ketat-target303.com/",
            "Mudah",
            "Prioritas cek akhir",
        ),
        make_record(
            2,
            "sedang-target303.com",
            "https://sedang-target303.com/",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(
            3,
            "weak-target303.com",
            "https://weak-target303.com/",
            "Susah",
            "Tahan",
        ),
        make_record(
            4,
            "err500-target.example",
            "https://err500-target.example/",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(
            5,
            "myadmin303.com",
            "https://myadmin303.com/",
            "Sedang",
            "Perlu uji buka",
        ),
    ];

    let batch = classify_records(&records, CheckMode::PassiveOsint, &cfg).await;
    assert_eq!(batch.total_selected, 5);
    assert_eq!(batch.tier_counts.keamanan_ketat, 1);
    assert_eq!(batch.tier_counts.keamanan_sedang, 2); // sedang-target303.com + admin303.com
    assert_eq!(batch.tier_counts.keamanan_lemah, 2); // weak-target303.com + err500-target.example
    assert_eq!(batch.tier_counts.total(), 5);

    // Inspect ketat-target303.com
    let ketat = &batch.records[0];
    assert_eq!(ketat.security_tier, SecurityTier::KeamananKetat);
    let ba = &ketat.submission.dossier_data.bukti_aktif;
    assert_eq!(ba.http_status, Some(200));
    assert!(ba.http_headers_ringkas.contains("cloudflare"));
    assert!(ba.http_headers_ringkas.contains("strict-transport-security"));
    assert!(ba.ip_publik.contains(&"172.67.182.126".to_string()));
    assert!(ba.nameservers.contains(&"eva.ns.cloudflare.com".to_string()));
    assert_eq!(ba.registrar, "NameCheap, Inc.");
    assert!(ba.whois_created_at.is_some());
    assert!(ketat.submission.claims_json.found_at.is_some());
    assert!(ketat
        .submission
        .claims_json
        .tools_used
        .contains(&"doh_dns_query".to_string()));
    assert!(ketat
        .submission
        .claims_json
        .tools_used
        .contains(&"rdap_lookup".to_string()));
    assert!(ketat
        .submission
        .claims_json
        .tools_used
        .contains(&"http_passive_get".to_string()));

    // Inspect weak-target303.com (TEST-NET-3 IP 203.0.113.55 allowed, plain HTTP via x-mock-tls=false)
    let weak = &batch.records[2];
    assert_eq!(weak.security_tier, SecurityTier::KeamananLemah);
    assert_eq!(weak.submission.dossier_data.bukti_aktif.http_status, Some(200));
    assert!(weak
        .submission
        .dossier_data
        .bukti_aktif
        .ip_publik
        .contains(&"203.0.113.55".to_string()));
    assert!(weak
        .submission
        .dossier_data
        .elemen_judol
        .kata_kunci_promosi
        .contains(&"slot gacor".to_string()));

    // Inspect myadmin303.com (domain name containing "admin" was not falsely blocked)
    assert_eq!(batch.records[4].security_tier, SecurityTier::KeamananSedang);
    assert_eq!(
        batch.records[4].submission.dossier_data.bukti_aktif.http_status,
        Some(200)
    );

    let catalog = ItemCodeCatalog::from_embedded().unwrap();
    for item in &batch.records {
        assert!(!item.classification_reasons.is_empty());
        assert!(validate_r4_submission(&item.submission, &catalog).is_empty());
    }

    assert_r4_clean(&state.snapshot());
    handle.abort();
}

#[tokio::test]
async fn m2_03_parked_and_nxdomain_safety_flags_and_preservation() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let records = vec![
        make_record(
            1,
            "parked-slot.cfd",
            "https://parked-slot.cfd/",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(
            2,
            "dead-nxdomain.us",
            "https://dead-nxdomain.us/",
            "Susah",
            "Tahan",
        ),
    ];

    let batch = classify_records(&records, CheckMode::PassiveOsint, &cfg).await;
    assert_eq!(batch.total_selected, 2, "Parked and NXDOMAIN records must never be dropped");
    assert_eq!(batch.tier_counts.keamanan_lemah, 2);

    let parked = &batch.records[0];
    assert!(parked.safety_flags.contains(&"parked".to_string()));
    assert_eq!(parked.submission.internal_tracking.status_internal, "warning_parked");

    let nxd = &batch.records[1];
    assert!(nxd.safety_flags.contains(&"nxdomain".to_string()));
    assert_eq!(nxd.submission.internal_tracking.status_internal, "warning_nxdomain");
    assert_eq!(
        nxd.submission
            .dossier_data
            .tindakan_dan_status_down
            .status_efek_baseline
            .dns_status
            .as_deref(),
        Some("NXDOMAIN")
    );
    assert!(
        nxd.submission
            .dossier_data
            .tindakan_dan_status_down
            .status_efek_setelah_tindakan
            .is_down_atau_nxdomain
    );

    // Verify dead-nxdomain.us did NOT trigger an HTTP /target fetch
    let reqs = state.snapshot();
    assert!(
        !reqs.iter().any(|r| r.path.contains("/target/dead-nxdomain.us")),
        "NXDOMAIN must skip target HTTP fetch"
    );
    assert_r4_clean(&reqs);
    handle.abort();
}

#[tokio::test]
async fn m2_04_ssrf_rebind_aaaa_and_redirect_guards() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);
    let allowlist = cfg.build_allowlist();

    // Direct URL SSRF checks even with allow_mock_loopback=true
    for evil in [
        "http://127.0.0.1:8080/admin",
        "http://localhost/secret",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/",
        "http://0177.0.0.1/",
        "http://0x7f000001/",
        "http://2130706433/",
        "http://[::ffff:127.0.0.1]/",
        &format!("{base}/admin"),
    ] {
        let u = Url::parse(evil).unwrap();
        assert!(
            validate_outbound_url(&u, Some(&allowlist)).is_err(),
            "SSRF guard must block {evil}"
        );
    }

    let records = vec![
        make_record(
            1,
            "rebind-private.example",
            "https://rebind-private.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            2,
            "aaaa-rebind.example",
            "https://aaaa-rebind.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            3,
            "redirect-ssrf.example",
            "https://redirect-ssrf.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            4,
            "redirect-admin.example",
            "https://redirect-admin.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            5,
            "redirect-forbidden.example",
            "https://redirect-forbidden.example/",
            "Susah",
            "Tahan",
        ),
    ];

    let batch = classify_records(&records, CheckMode::PassiveOsint, &cfg).await;
    assert_eq!(batch.total_selected, 5);
    assert_eq!(batch.tier_counts.keamanan_lemah, 5);

    for (i, rec) in batch.records.iter().enumerate().take(4) {
        assert!(
            rec.safety_flags
                .contains(&"ssrf_private_ip_blocked".to_string()),
            "expected ssrf_private_ip_blocked on record {i}, got {:?}",
            rec.safety_flags
        );
    }
    assert!(
        batch.records[4]
            .safety_flags
            .contains(&"r4_forbidden_path_blocked".to_string()),
        "expected r4_forbidden_path_blocked on redirect-forbidden.example, got {:?}",
        batch.records[4].safety_flags
    );

    let reqs = state.snapshot();
    assert!(
        !reqs.iter().any(|r| r.path.contains("/target/rebind-private.example")),
        "rebind-private.example must NEVER trigger HTTP target fetch"
    );
    assert!(
        !reqs.iter().any(|r| r.path.contains("/target/aaaa-rebind.example")),
        "aaaa-rebind.example must NEVER trigger HTTP target fetch"
    );
    assert!(
        !reqs.iter().any(|r| r.path == "/admin"),
        "redirect to /admin on loopback must be blocked by allowlist prefix"
    );
    assert!(
        !reqs.iter().any(|r| r.path.contains(".env")),
        "redirect to /.env must be blocked by R4 safe probe path check"
    );
    assert_r4_clean(&reqs);
    handle.abort();
}

#[tokio::test]
async fn m2_05_timeout_redirect_loop_non_utf8_oversized_and_malformed_json() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    // 1. Slow target (8000ms delay) under 4500ms budget in Hybrid mode
    let slow_rec = vec![make_record(
        1,
        "slow-target.example",
        "https://slow-target.example/",
        "Susah",
        "Tahan",
    )];
    let t0 = Instant::now();
    let slow_batch = classify_records(&slow_rec, CheckMode::Hybrid, &cfg).await;
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 6500,
        "slow-target.example took {elapsed_ms}ms (expected < 6500ms)"
    );
    assert!(slow_batch.records[0]
        .safety_flags
        .contains(&"osint_timeout".to_string()));
    // Hybrid falls back to CSV baseline (Susah/Tahan -> KeamananKetat)
    assert_eq!(
        slow_batch.records[0].security_tier,
        SecurityTier::KeamananKetat
    );

    // 2. Redirect loop, non-UTF8 oversized body, malformed JSON DoH/RDAP
    state.clear();
    let edge_records = vec![
        make_record(
            1,
            "loop-redirect.example",
            "https://loop-redirect.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            2,
            "nonutf8-oversized.example",
            "https://nonutf8-oversized.example/",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(
            3,
            "badjson-doh.example",
            "https://badjson-doh.example/",
            "Sedang",
            "Perlu uji buka",
        ),
    ];

    let batch = classify_records(&edge_records, CheckMode::PassiveOsint, &cfg).await;
    assert_eq!(batch.total_selected, 3);

    // Redirect loop terminates cleanly and classifies KeamananLemah
    let loop_rec = &batch.records[0];
    assert_eq!(loop_rec.security_tier, SecurityTier::KeamananLemah);
    assert!(loop_rec.safety_flags.contains(&"redirect_loop".to_string()));
    assert!(!loop_rec
        .submission
        .dossier_data
        .iklan_dan_pelacak
        .redirect_chain
        .is_empty());
    assert!(
        loop_rec
            .submission
            .dossier_data
            .iklan_dan_pelacak
            .redirect_chain
            .len()
            <= 6
    );

    // Non-UTF8 & oversized body parses trackers cleanly without panic
    let big_rec = &batch.records[1];
    assert_eq!(big_rec.security_tier, SecurityTier::KeamananSedang);
    assert_eq!(
        big_rec
            .submission
            .dossier_data
            .iklan_dan_pelacak
            .google_analytics_id
            .as_deref(),
        Some("G-TEST123456")
    );
    assert_eq!(
        big_rec
            .submission
            .dossier_data
            .iklan_dan_pelacak
            .google_tag_manager_id
            .as_deref(),
        Some("GTM-XYZ789")
    );
    assert_eq!(
        big_rec
            .submission
            .dossier_data
            .iklan_dan_pelacak
            .google_adsense_id
            .as_deref(),
        Some("ca-pub-1234567890123456")
    );
    assert_eq!(
        big_rec
            .submission
            .dossier_data
            .iklan_dan_pelacak
            .meta_pixel_id
            .as_deref(),
        Some("998877665544")
    );

    // Malformed DoH/RDAP JSON does not crash HTTP observation
    let bad_json_rec = &batch.records[2];
    assert_eq!(bad_json_rec.security_tier, SecurityTier::KeamananSedang);
    assert_eq!(
        bad_json_rec.submission.dossier_data.bukti_aktif.http_status,
        Some(200)
    );

    assert_r4_clean(&state.snapshot());
    assert!(
        state
            .snapshot()
            .iter()
            .any(|r| r.path.contains("loop-redirect.example") && r.query.starts_with("hop="))
    );
    handle.abort();
}

#[tokio::test]
async fn m2_06_hybrid_mode_determinism_and_tier_disjointness() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let records = vec![
        make_record(
            1,
            "ketat-target303.com",
            "https://ketat-target303.com/",
            "Mudah",
            "Prioritas cek akhir",
        ),
        make_record(
            2,
            "sedang-target303.com",
            "https://sedang-target303.com/",
            "Sedang",
            "Perlu uji buka",
        ),
        make_record(
            3,
            "weak-target303.com",
            "https://weak-target303.com/",
            "Susah",
            "Tahan",
        ),
        make_record(
            4,
            "parked-slot.cfd",
            "https://parked-slot.cfd/",
            "Susah",
            "Tahan",
        ),
        make_record(
            5,
            "dead-nxdomain.us",
            "https://dead-nxdomain.us/",
            "Susah",
            "Tahan",
        ),
    ];

    let run1 = classify_records(&records, CheckMode::Hybrid, &cfg).await;
    let run2 = classify_records(&records, CheckMode::Hybrid, &cfg).await;

    assert_eq!(run1.tier_counts, run2.tier_counts);
    assert_eq!(run1.tier_counts.keamanan_ketat, 1);
    assert_eq!(run1.tier_counts.keamanan_sedang, 1);
    assert_eq!(run1.tier_counts.keamanan_lemah, 3);
    assert_eq!(run1.tier_counts.total(), run1.total_selected);

    for (a, b) in run1.records.iter().zip(run2.records.iter()) {
        assert_eq!(a.security_tier, b.security_tier);
        assert_eq!(a.safety_flags, b.safety_flags);
        assert_eq!(a.classification_reasons, b.classification_reasons);
        assert!(!a.classification_reasons.is_empty());
        assert!(a
            .classification_reasons
            .iter()
            .any(|r| r.contains("CSV baseline:")));
        assert!(a
            .submission
            .claims_json
            .tools_used
            .contains(&"csv_audit_import".to_string()));
    }

    assert_r4_clean(&state.snapshot());
    handle.abort();
}

#[tokio::test]
async fn m2_07_slow_target_passive_osint_timeout_deterministic() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let slow_rec = vec![make_record(
        1,
        "slow-target.example",
        "https://slow-target.example/",
        "Mudah",
        "Prioritas cek akhir",
    )];

    // Default 4500ms budget against 8000ms delayed target in PassiveOsint mode
    let t0 = Instant::now();
    let batch = classify_records(&slow_rec, CheckMode::PassiveOsint, &cfg).await;
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 6500,
        "slow-target.example took {elapsed_ms}ms (expected < 6500ms)"
    );

    let item = &batch.records[0];
    let obs = item.osint_observation.as_ref().expect("observation present");
    assert!(obs.timed_out, "obs.timed_out must be true on slow target");
    assert!(
        item.safety_flags.contains(&"osint_timeout".to_string()),
        "safety_flags must contain osint_timeout, got {:?}",
        item.safety_flags
    );
    assert_eq!(item.security_tier, SecurityTier::KeamananSedang);

    // Repeat with shorter budget to verify deterministic timeout across repeated runs
    let mut fast_timeout_cfg = cfg.clone();
    fast_timeout_cfg.per_target_timeout_ms = 400;
    for run in 0..3 {
        let rep = classify_records(&slow_rec, CheckMode::PassiveOsint, &fast_timeout_cfg).await;
        let rep_item = &rep.records[0];
        let rep_obs = rep_item.osint_observation.as_ref().unwrap();
        assert!(rep_obs.timed_out, "run {run}: obs.timed_out must be true");
        assert!(
            rep_item.safety_flags.contains(&"osint_timeout".to_string()),
            "run {run}: missing osint_timeout"
        );
        assert_eq!(
            rep_item.security_tier,
            SecurityTier::KeamananSedang,
            "run {run}: PassiveOsint timeout must classify KeamananSedang"
        );
    }

    assert_r4_clean(&state.snapshot());
    handle.abort();
}

#[tokio::test]
async fn m2_08_percent_encoded_r4_paths_and_split_allowlist_blocked() {
    let (base, state, handle) = start_mock_server().await;
    let cfg = mock_config(&base);

    let records = vec![
        make_record(
            1,
            "redirect-encoded-admin.example",
            "https://redirect-encoded-admin.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            2,
            "redirect-encoded-env.example",
            "https://redirect-encoded-env.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            3,
            "redirect-double-encoded-admin.example",
            "https://redirect-double-encoded-admin.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            4,
            "redirect-to-doh.example",
            "https://redirect-to-doh.example/",
            "Susah",
            "Tahan",
        ),
        make_record(
            5,
            "redirect-to-rdap.example",
            "https://redirect-to-rdap.example/",
            "Susah",
            "Tahan",
        ),
    ];

    let batch = classify_records(&records, CheckMode::PassiveOsint, &cfg).await;
    assert_eq!(batch.total_selected, 5);
    assert_eq!(batch.tier_counts.keamanan_lemah, 5);

    for (idx, item) in batch.records.iter().enumerate().take(3) {
        let obs = item.osint_observation.as_ref().expect("observation present");
        assert!(obs.r4_blocked, "record {idx} must have obs.r4_blocked == true");
        assert!(
            item.safety_flags
                .contains(&"r4_forbidden_path_blocked".to_string()),
            "record {idx} missing r4_forbidden_path_blocked: {:?}",
            item.safety_flags
        );
        assert_eq!(item.security_tier, SecurityTier::KeamananLemah);
    }

    for (idx, item) in batch.records.iter().enumerate().take(5).skip(3) {
        let obs = item.osint_observation.as_ref().expect("observation present");
        assert!(
            obs.ssrf_blocked,
            "record {idx} must block cross-service mock redirect via split allowlist"
        );
        assert!(
            item.safety_flags
                .contains(&"ssrf_private_ip_blocked".to_string()),
            "record {idx} missing ssrf_private_ip_blocked: {:?}",
            item.safety_flags
        );
        assert_eq!(item.security_tier, SecurityTier::KeamananLemah);
    }

    let reqs = state.snapshot();
    for r in &reqs {
        let low = r.path.to_ascii_lowercase();
        assert!(!low.contains("/admin"), "unexpected /admin request: {}", r.path);
        assert!(!low.contains(".env"), "unexpected .env request: {}", r.path);
        assert!(!low.contains("%61dmin"), "unexpected %61dmin request: {}", r.path);
        assert!(!low.contains("%2eenv"), "unexpected %2eenv request: {}", r.path);
        assert!(
            !low.contains("%2561dmin"),
            "unexpected %2561dmin request: {}",
            r.path
        );
        assert!(
            !r.query.contains("name=evil.com"),
            "redirect must not reach mock /dns-query: {}",
            r.query
        );
        assert!(
            r.path != "/rdap/domain/ketat-target303.com",
            "redirect must not reach mock /rdap/domain/ketat-target303.com"
        );
    }
    assert_r4_clean(&reqs);
    handle.abort();
}
