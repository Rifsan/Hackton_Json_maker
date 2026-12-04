use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::Html,
    routing::{get, post},
};
use hackton_json_maker::{Bundle, convert_csv};
use serde_json::{Value, json};

const LIMIT: usize = 16 * 1024 * 1024;
const PAGE: &str = include_str!("../assets/index.html");

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = run().await {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    if let Some(command) = args.next() {
        if command == "--help" || command == "-h" {
            println!("hackton-json-maker [--convert INPUT.csv OUTPUT.json]");
            return Ok(());
        }
        if command != "--convert" {
            return Err("Gunakan --help untuk melihat opsi.".into());
        }
        let input = PathBuf::from(args.next().ok_or("Tentukan file CSV.")?);
        let output = PathBuf::from(args.next().ok_or("Tentukan file JSON tujuan.")?);
        if args.next().is_some() {
            return Err("Format: --convert INPUT.csv OUTPUT.json".into());
        }
        return convert_file(&input, &output);
    }

    let listener = match tokio::net::TcpListener::bind("127.0.0.1:3030").await {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            tokio::net::TcpListener::bind("127.0.0.1:0").await?
        }
        Err(error) => return Err(error.into()),
    };
    println!("Hackton JSON Maker: http://{}", listener.local_addr()?);
    let app = Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/convert", post(convert))
        .layer(DefaultBodyLimit::max(LIMIT));
    axum::serve(listener, app).await?;
    Ok(())
}

fn convert_file(input: &Path, output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if fs::metadata(input)?.len() > LIMIT as u64 {
        return Err("CSV melebihi 16 MiB.".into());
    }
    let bundle = convert_csv(&fs::read(input)?)?;
    let body = serde_json::to_vec_pretty(&bundle)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    file.write_all(&body)?;
    file.write_all(b"\n")?;
    println!(
        "{} draf disimpan ke {}",
        bundle.summary.drafts,
        output.display()
    );
    Ok(())
}

async fn convert(body: Bytes) -> Result<Json<Bundle>, (StatusCode, Json<Value>)> {
    tokio::task::spawn_blocking(move || convert_csv(&body))
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "Konversi gagal."})),
            )
        })?
        .map(Json)
        .map_err(|error| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": error})),
            )
        })
}
