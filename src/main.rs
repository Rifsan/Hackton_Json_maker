use std::net::SocketAddr;
use std::process::ExitCode;

use hackathon_303_app::server::{AppState, build_router};

#[tokio::main]
async fn main() -> ExitCode {
    let info = hackathon_303_app::health_status();
    if info.status != "ok" || !info.template_valid || info.item_codes_count != 40 {
        eprintln!("Crate assets failed validation.");
        return ExitCode::FAILURE;
    }

    let bind_addr = std::env::var("H303_BIND_ADDR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            let port = std::env::var("PORT")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "3030".to_string());
            format!("127.0.0.1:{port}")
        });

    let addr: SocketAddr = match bind_addr.parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("Invalid bind address '{bind_addr}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let state = AppState::from_env();
    let app = build_router(state);

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind server on {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    let local_addr = listener.local_addr().unwrap_or(addr);
    println!("Hackathon 303 Operations server listening at http://{local_addr}");

    if let Err(err) = axum::serve(listener, app).await {
        eprintln!("Server exited with error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
