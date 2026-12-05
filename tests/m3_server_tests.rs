use std::io::Cursor;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hackathon_303_app::server::{AppState, build_router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use zip::ZipArchive;

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn m3_01_ui_health_item_codes_and_404_405() {
    let app = build_router(AppState::from_env());

    let ui_resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_html = String::from_utf8(ui_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(ui_html.contains("Hackathon 303"));
    assert!(ui_html.contains("keamanan ketat"));
    assert!(ui_html.contains("offline_csv"));

    let health_resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json = body_json(health_resp).await;
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["item_codes_count"], 40);

    let codes_resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/item-codes").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(codes_resp.status(), StatusCode::OK);
    let codes_json = body_json(codes_resp).await;
    assert_eq!(codes_json["items"].as_array().unwrap().len(), 40);

    let wrong_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/run-check")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    let not_found = app
        .oneshot(Request::builder().uri("/api/does-not-exist").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn m3_02_multipart_upload_run_check_edit_reset_and_zip() {
    let app = build_router(AppState::from_env());

    let boundary = "----H303TestBoundary";
    let csv_payload = concat!(
        "link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal\n",
        "https://www.slotgacor1.com/promo,slotgacor1.com,Mudah,Prioritas cek akhir,Judi Online (Judol)\n",
        "https://togel2.example.com/,togel2.example.com,Sedang,Perlu uji buka,Judi Online (Judol)\n",
        "https://ketat3.net/,ketat3.net,Susah,Tahan,Tercantum di daftar publik\n",
        "https://benign.org/,benign.org,Mudah,Tahan,Situs Normal / Resmi (Benign)\n"
    );
    let multipart_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.csv\"\r\nContent-Type: text/csv\r\n\r\n{csv_payload}\r\n--{boundary}--\r\n"
    );

    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/csv/upload")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_json = body_json(up_resp).await;
    assert_eq!(up_json["ingestion_summary"]["total_rows"], 4);
    assert_eq!(up_json["filter_counts"]["total_filtered"], 3);

    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/run-check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "mode": "offline_csv",
                        "selection": "all",
                        "include_synthetic": false,
                        "include_potential": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);
    let run_json = body_json(run_resp).await;
    assert_eq!(run_json["selected_count"], 3);
    assert_eq!(run_json["tier_counts"]["keamanan_lemah"], 1);
    assert_eq!(run_json["tier_counts"]["keamanan_sedang"], 1);
    assert_eq!(run_json["tier_counts"]["keamanan_ketat"], 1);

    let detail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/records/1/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let mut detail = body_json(detail_resp).await;
    let mut sub = detail["submission"].take();

    // Stripping required key must be rejected with 400
    let mut stripped = sub.clone();
    stripped.as_object_mut().unwrap().remove("dossier_data");
    let bad_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/records/1/json")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "submission": stripped }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);

    // Valid edit + tier override
    sub["claims_json"]["team"] = json!("Tim-M3-Test");
    sub["claims_json"]["claims"] = json!([{ "item_code": "EVID_BASIC", "evidence_page": 2 }]);
    let put_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/records/1/json")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "submission": sub,
                        "security_tier": "keamanan_ketat"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_ok.status(), StatusCode::OK);

    // Export ZIP split by tier
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/export/zip")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "tier_filter": "all", "split_by_tier": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let zip_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    let archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    assert_eq!(archive.len(), 3);

    // Reset record 1
    let reset_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/records/1/reset")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    let reset_json = body_json(reset_resp).await;
    assert_eq!(reset_json["record_summary"]["is_edited"], false);
    assert_ne!(reset_json["submission"]["claims_json"]["team"], "Tim-M3-Test");
}

#[tokio::test]
async fn m3_03_live_screenshot_preview_and_json_image_export() {
    use axum::{Router, response::Html, routing::get};
    use hackathon_303_app::osint::OsintConfig;
    use hackathon_303_app::screenshot::find_browser_binary;

    if find_browser_binary().is_none() {
        eprintln!("Skipping m3_03: Chrome/Edge binary not found on host");
        return;
    }

    // Start local mock HTML page for deterministic headless screenshot test
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_router = Router::new().fallback(get(|| async {
        Html("<html><body style='background:#0f172a;color:#38bdf8;font-family:sans-serif;padding:40px;'><h1>Target Judol Test Page</h1><p>Slot Gacor Mock Evidence</p></body></html>")
    }));
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    let osint_cfg = OsintConfig::with_mock_endpoints(
        None,
        None,
        Some(format!("http://{mock_addr}/target")),
    );
    let app = build_router(AppState::from_env().with_osint_config(osint_cfg));

    let csv_payload = "link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal\nhttps://slotmock303.com/,slotmock303.com,Mudah,Prioritas cek akhir,Judi Online (Judol)\n";
    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/csv/upload")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "csv": csv_payload }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/run-check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "mode": "offline_csv",
                        "selection": "all",
                        "include_synthetic": false,
                        "include_potential": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);

    // Trigger single-target screenshot capture
    let ss_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/records/1/screenshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ss_post.status(), StatusCode::OK);
    let ss_json = body_json(ss_post).await;
    assert_eq!(ss_json["ok"], true);
    let file_path = ss_json["file_path"].as_str().unwrap();
    assert!(file_path.starts_with("image/") && file_path.ends_with(".png"));
    assert!(ss_json["byte_len"].as_u64().unwrap() > 1000);

    // Fetch live PNG for UI <img> preview
    let ss_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/records/1/screenshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ss_get.status(), StatusCode::OK);
    assert_eq!(
        ss_get.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    let png_bytes = ss_get.into_body().collect().await.unwrap().to_bytes();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // Export ZIP with json/ & image/ folder layout
    let zip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/export/zip")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "tier_filter": "all",
                        "split_by_tier": true,
                        "package_layout": "json_and_image"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let zip_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    let archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let names: Vec<String> = (0..archive.len())
        .map(|i| archive.name_for_index(i).unwrap().unwrap().to_string())
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("keamanan_lemah/json/") && n.ends_with(".json")),
        "missing json folder entry in ZIP: {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("keamanan_lemah/image/") && n.ends_with(".png")),
        "missing image folder entry in ZIP: {names:?}"
    );

    // Export folders directly to disk
    let out_dir = std::env::temp_dir().join(format!("h303_folder_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    let folder_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/export/folder")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "out_dir": out_dir.display().to_string(),
                        "tier_filter": "all",
                        "split_by_tier": false,
                        "package_layout": "json_and_image"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(folder_resp.status(), StatusCode::OK);
    let folder_json = body_json(folder_resp).await;
    assert_eq!(folder_json["json_count"], 1);
    assert_eq!(folder_json["image_count"], 1);
    assert!(out_dir.join("json").join("0001_slotmock303.com.json").is_file());
    assert!(out_dir.join("image").join("0001_slotmock303.com.png").is_file());
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[tokio::test]
async fn m3_04_smart_finder_data_to_image_and_image_to_url() {
    use axum::{Router, routing::post};

    // Tiny valid 1x1 PNG base64
    let tiny_png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mock_fc = Router::new()
        .route(
            "/v2/search",
            post(|| async {
                axum::Json(json!({
                    "success": true,
                    "data": {
                        "web": [
                            {
                                "url": "https://slotgacor99.example/",
                                "title": "Slot Gacor 99 Resmi",
                                "description": "Deposit QRIS"
                            }
                        ]
                    }
                }))
            }),
        )
        .route(
            "/v2/scrape",
            post(move || async move {
                axum::Json(json!({
                    "success": true,
                    "data": {
                        "markdown": "# Slot Gacor 99\nMaxwin Toto Macau",
                        "links": ["https://slotgacor99.example/promo"],
                        "screenshot": format!("data:image/png;base64,{tiny_png_b64}"),
                        "metadata": {
                            "title": "Slot Gacor 99",
                            "statusCode": 200
                        }
                    }
                }))
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_fc).await;
    });

    let app = build_router(AppState::from_env().with_firecrawl_base(format!("http://{addr}")));

    // 1. Mode A: Data -> Image & URL
    let find_img_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/smart/find-image")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "query": "Slot Gacor 99",
                        "api_key": "fc-test-mock-key",
                        "add_to_records": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(find_img_resp.status(), StatusCode::OK);
    let find_img_json = body_json(find_img_resp).await;
    assert_eq!(find_img_json["ok"], true);
    assert_eq!(find_img_json["seed_domain"], "slotgacor99.example");
    assert_eq!(find_img_json["source_stage"], "firecrawl_scrape");
    assert_eq!(find_img_json["index"], 1);
    assert!(
        find_img_json["submission"]["dossier_data"]["bukti_aktif"]["screenshot_utama"]["file_path"]
            .as_str()
            .unwrap()
            .starts_with("image/0001_")
    );

    // Fetch live PNG preview from /api/records/1/screenshot
    let ss_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/records/1/screenshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ss_get.status(), StatusCode::OK);
    let png_bytes = ss_get.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    // 2. Mode B: Image -> URL & Full JSON
    let boundary = "----H303SmartImgBoundary";
    let mut multipart = Vec::new();
    multipart.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"hint_query\"\r\n\r\nSlot Gacor 99\r\n"
        )
        .as_bytes(),
    );
    multipart.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"api_key\"\r\n\r\nfc-test-mock-key\r\n"
        )
        .as_bytes(),
    );
    multipart.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bukti_slotgacor.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    multipart.extend_from_slice(&png_bytes);
    multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let find_url_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/smart/find-url-from-image")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(find_url_resp.status(), StatusCode::OK);
    let find_url_json = body_json(find_url_resp).await;
    assert_eq!(find_url_json["ok"], true);
    assert_eq!(find_url_json["index"], 2);
    assert_eq!(
        find_url_json["analysis"]["best_match"]["seed_domain"],
        "slotgacor99.example"
    );

    // 3. Batch enrich missing images when uploaded CSV record lacks image
    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/csv/upload")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "csv": "link,kategori_asal\nhttps://slotgacor99.example/,Judi Online (Judol)\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/run-check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "mode": "offline_csv", "selection": "all", "include_synthetic": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);

    let enrich_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/smart/enrich-missing-images")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "limit": 5, "api_key": "fc-test-mock-key" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enrich_resp.status(), StatusCode::OK);
    let enrich_json = body_json(enrich_resp).await;
    assert_eq!(enrich_json["attempted"], 1);
    assert_eq!(enrich_json["succeeded"], 1);
}

#[tokio::test]
async fn m3_05_live_inspect_detects_active_down_and_transition() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::{Router, response::Html, routing::get};
    use hackathon_303_app::osint::OsintConfig;

    let toggle = Arc::new(AtomicBool::new(true));
    let toggle_srv = Arc::clone(&toggle);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mock_sites = Router::new()
        .route(
            "/target/live-site.example/",
            get(move || {
                let up = toggle_srv.load(Ordering::Relaxed);
                async move {
                    if up {
                        (StatusCode::OK, Html("<html><body>Site Alive</body></html>"))
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Html("<html><body>Site Went Down</body></html>"),
                        )
                    }
                }
            }),
        )
        .route(
            "/target/blocked-site.example/",
            get(|| async {
                (
                    StatusCode::OK,
                    Html("<html><body>Situs diblokir TrustPositif Kominfo</body></html>"),
                )
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_sites).await;
    });

    let osint_cfg =
        OsintConfig::with_mock_endpoints(None, None, Some(format!("http://{addr}/target")));
    let app = build_router(AppState::from_env().with_osint_config(osint_cfg));

    let csv_payload = concat!(
        "link,kategori_asal\n",
        "https://live-site.example/,Judi Online (Judol)\n",
        "https://blocked-site.example/,Judi Online (Judol)\n"
    );
    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/csv/upload")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "csv": csv_payload }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/run-check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "mode": "offline_csv", "selection": "all", "include_synthetic": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);

    // Sweep 1: live-site.example -> Aktif, blocked-site.example -> Diblokir
    let s1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/live-inspect/scan-now")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "concurrency": 8 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1.status(), StatusCode::OK);
    let s1_json = body_json(s1).await;
    assert_eq!(s1_json["counts"]["aktif"], 1);
    assert_eq!(s1_json["counts"]["diblokir"], 1);
    assert_eq!(s1_json["counts"]["baru_mati"], 0);

    // Toggle live-site.example down & run Sweep 2
    toggle.store(false, Ordering::Relaxed);
    let s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/live-inspect/scan-now")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "concurrency": 8 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s2.status(), StatusCode::OK);
    let s2_json = body_json(s2).await;
    assert_eq!(s2_json["counts"]["down"], 1);
    assert_eq!(s2_json["counts"]["baru_mati"], 1);

    // Verify filter ?live_status=baru_mati returns only live-site.example
    let list_baru = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/records?live_status=baru_mati")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_baru.status(), StatusCode::OK);
    let list_json = body_json(list_baru).await;
    assert_eq!(list_json["total"], 1);
    assert_eq!(list_json["items"][0]["seed_domain"], "live-site.example");
    assert_eq!(list_json["items"][0]["went_down"], true);

    // Verify JSON field status_efek_setelah_tindakan synced
    let detail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/records/1/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let detail_json = body_json(detail_resp).await;
    assert_eq!(
        detail_json["submission"]["dossier_data"]["tindakan_dan_status_down"]
            ["status_efek_setelah_tindakan"]["is_down_atau_nxdomain"],
        true
    );

    // Start & Stop background auto-refresh cleanly
    let start_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/live-inspect/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "interval_sec": 1, "concurrency": 16 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json = body_json(start_resp).await;
    assert_eq!(start_json["running"], true);
    assert_eq!(start_json["interval_sec"], 1);

    let stop_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/live-inspect/stop")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stop_resp.status(), StatusCode::OK);
    let stop_json = body_json(stop_resp).await;
    assert_eq!(stop_json["running"], false);
}

#[tokio::test]
async fn m3_06_netra_ai_and_per_link_folder_export() {
    use axum::routing::post;
    use tokio::net::TcpListener;

    let netra_app = axum::Router::new().route(
        "/v1/chat/completions",
        post(|| async move {
            (
                StatusCode::OK,
                axum::Json(json!({
                    "model": "deepseek/deepseek-v4.1-flash:uncensored",
                    "choices": [{
                        "message": {
                            "content": "{\"ringkasan\":\"Ringkasan Netra DeepSeek valid untuk contoh-slot.test.\",\"category_claim\":\"judol\",\"keywords\":[\"slot\",\"qris\"],\"next_actions\":[\"Ekspor PDF\"]}"
                        }
                    }]
                })),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, netra_app).await.unwrap();
    });

    let state = AppState::from_env().with_netra_base(format!("http://{addr}/v1"));
    let app = build_router(state);

    let boundary = "----H303TestBoundaryM306";
    let csv_bytes = "link,bentuk_catat,tingkat_verifikasi,status_audit,kategori_asal,sumber_data,overlap_antrean_iqbal,alasan,prioritas_tindak_lanjut\nhttps://contoh-slot.test,contoh-slot.test,terverifikasi,terverifikasi,Judi Online (Judol),audit,,bukti publik aktif,tinggi\n";
    let multipart_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"audit.csv\"\r\nContent-Type: text/csv\r\n\r\n{csv_bytes}\r\n--{boundary}--\r\n"
    );
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/csv/upload")
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::OK);

    let run = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/run-check")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "mode": "offline_csv", "selection": "all" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run.status(), StatusCode::OK);

    let ai_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/ai/analyze/1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "netra_api_key": "mock-netra-key" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ai_resp.status(), StatusCode::OK);
    let ai_json = body_json(ai_resp).await;
    assert_eq!(ai_json["netra_live"], true);
    assert!(
        ai_json["ringkasan"]
            .as_str()
            .unwrap()
            .contains("Netra DeepSeek")
    );

    let play_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/ai/apply-playbook")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(play_resp.status(), StatusCode::OK);

    // 1) Test panitia_bulk layout: 1 folder json/ (<domain>.json pure panitia schema) + 1 bulk image/
    let bulk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/export/zip")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "package_layout": "panitia_bulk" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bulk_resp.status(), StatusCode::OK);
    let bulk_bytes = bulk_resp.into_body().collect().await.unwrap().to_bytes();
    let mut bz = ZipArchive::new(Cursor::new(bulk_bytes)).unwrap();
    let bnames: Vec<String> = (0..bz.len())
        .map(|i| bz.name_for_index(i).unwrap().unwrap().to_string())
        .collect();
    assert!(
        bnames.iter().any(|n| n == "json/contoh-slot.test.json"),
        "expected json/contoh-slot.test.json in {bnames:?}"
    );
    let mut bf = bz.by_name("json/contoh-slot.test.json").unwrap();
    let mut b_text = String::new();
    std::io::Read::read_to_string(&mut bf, &mut b_text).unwrap();
    let b_json: Value = serde_json::from_str(&b_text).unwrap();
    assert!(b_json.get("_schema_info").is_none());
    assert_eq!(b_json["seed_domain"], "contoh-slot.test");
    assert!(
        b_json["ai_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").to_ascii_lowercase().contains("deepseek"))
    );

    // 2) Test per_link_folder layout
    let zip_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/export/zip")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "package_layout": "per_link_folder" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let zip_bytes = zip_resp.into_body().collect().await.unwrap().to_bytes();
    let mut z = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let names: Vec<String> = (0..z.len())
        .map(|i| z.name_for_index(i).unwrap().unwrap().to_string())
        .collect();
    assert!(names.iter().any(|n| n.ends_with("/dossier.json")));
    assert!(names.iter().any(|n| n.ends_with("/claims.json")));
    assert!(names.iter().any(|n| n.ends_with("/evidence.md")));

    let claims_name = names.iter().find(|n| n.ends_with("/claims.json")).unwrap().clone();
    let mut cf = z.by_name(&claims_name).unwrap();
    let mut claims_text = String::new();
    std::io::Read::read_to_string(&mut cf, &mut claims_text).unwrap();
    assert!(claims_text.to_ascii_lowercase().contains("deepseek"));

    // 3) Verify unified Audit_Semua_Data CSV ingests cleanly if present on disk
    let unified = std::path::Path::new(
        r"c:\Users\acer\Downloads\asetsklripsi\Audit_Semua_Data\gabungan_data_mentah\gabungan_data_mentah_terkurasi.csv",
    );
    if unified.is_file() {
        let ingested = hackathon_303_app::csv_ingest::load_csv_file(unified).unwrap();
        assert_eq!(
            ingested.summary.schema_mode,
            hackathon_303_app::models::CsvSchemaMode::RifsanFull
        );
        assert!(ingested.rows.len() > 9000);
    }
}
