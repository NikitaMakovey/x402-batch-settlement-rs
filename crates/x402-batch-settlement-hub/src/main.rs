//! `x402-hub`: batch-settlement seller + facilitator. Configuration: `HUB_*`
//! environment variables (see the README). `x402-hub healthcheck` probes a
//! running hub's `/readyz` on loopback.

use std::process::ExitCode;

use tracing_subscriber::EnvFilter;
use x402_batch_settlement_hub::HubConfig;

/// `x402-hub healthcheck`: exits 0 when `GET /readyz` on the local listener
/// answers 200 (container `HEALTHCHECK`; the runtime image has no curl).
fn healthcheck() -> ExitCode {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let port = std::env::var("HUB_LISTEN_ADDR")
        .ok()
        .and_then(|addr| addr.trim().parse::<SocketAddr>().ok())
        .map_or(8402, |addr| addr.port());
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let probe = || -> std::io::Result<bool> {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
        let mut head = [0u8; 12];
        stream.read_exact(&mut head)?;
        Ok(head.starts_with(b"HTTP/1.1 200"))
    };
    match probe() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) | Err(_) => ExitCode::FAILURE,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck();
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();
    let config = match HubConfig::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(%err, "invalid configuration");
            return ExitCode::from(2);
        }
    };
    match x402_batch_settlement_hub::startup::run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(%err, "hub stopped");
            ExitCode::FAILURE
        }
    }
}
