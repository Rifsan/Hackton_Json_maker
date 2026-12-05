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
