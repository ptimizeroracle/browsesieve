#![forbid(unsafe_code)]
//! `browsesieve` standalone dual-chokepoint CLI binary.
//!
//! Runs both the local HTTP/CONNECT egress firewall (`--egress-listen`, default
//! `127.0.0.1:8888`) and the unified HTTP `/json/*` + CDP WebSocket proxy
//! (`--cdp-listen`, default `127.0.0.1:9222`) in one process, emitting
//! structured JSONL audit records via `tracing` and shutting down cleanly on
//! `SIGINT`/`SIGTERM`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use browsesieve::{
    CdpProxy, EgressOptions, EgressProxy, PolicyConfig, SessionFirewall, SystemHostResolver,
    TracingAuditSink, UpstreamCdp,
};
use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Deterministic dual-chokepoint Same-Origin Policy & egress firewall for browser agents.
#[derive(Debug, Parser)]
#[command(name = "browsesieve", version, about)]
struct Cli {
    /// Optional path to a `browsesieve.yaml` v1 policy file.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Local socket address for the HTTP/CONNECT egress proxy (`--proxy-server`).
    #[arg(long, default_value = "127.0.0.1:8888")]
    egress_listen: SocketAddr,

    /// Local socket address for the unified `/json/*` + CDP WebSocket proxy (`--cdp-endpoint`).
    #[arg(long, default_value = "127.0.0.1:9222")]
    cdp_listen: SocketAddr,

    /// Upstream Chromium DevTools HTTP or WebSocket endpoint URL.
    #[arg(long, default_value = "http://127.0.0.1:9223")]
    upstream_cdp: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(false)
        .with_span_list(false)
        .init();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            tracing::error!(error = %msg, "browsesieve_startup_failed");
            eprintln!("browsesieve error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let config = match &cli.config {
        Some(path) => PolicyConfig::from_yaml_file(path)
            .map_err(|e| format!("failed to load config '{}': {e}", path.display()))?,
        None => PolicyConfig::default(),
    };
    config
        .validate()
        .map_err(|e| format!("invalid policy configuration: {e}"))?;

    let upstream = UpstreamCdp::from_url(&cli.upstream_cdp)
        .map_err(|e| format!("invalid --upstream-cdp '{}': {e}", cli.upstream_cdp))?;

    if cli.egress_listen.port() != 0 && cli.egress_listen == cli.cdp_listen {
        return Err(format!(
            "--egress-listen and --cdp-listen must not bind the same socket address ({})",
            cli.egress_listen
        ));
    }

    let config = Arc::new(config);
    let audit = Arc::new(TracingAuditSink);
    let firewall = Arc::new(SessionFirewall::new(Arc::clone(&config), audit.clone()));

    let cdp_handle = CdpProxy::start(
        cli.cdp_listen,
        upstream.clone(),
        Arc::clone(&config),
        Arc::clone(&firewall) as Arc<dyn browsesieve::CdpHook>,
        audit.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;

    let egress_opts = EgressOptions {
        resolver: Arc::new(SystemHostResolver),
        self_ports: vec![cdp_handle.local_addr().port()],
        hook: firewall,
        audit,
    };

    let egress_handle =
        match EgressProxy::start(cli.egress_listen, Arc::clone(&config), egress_opts).await {
            Ok(h) => h,
            Err(e) => {
                cdp_handle.shutdown().await;
                return Err(e.to_string());
            }
        };

    tracing::info!(
        egress_listen = %egress_handle.local_addr(),
        cdp_listen = %cdp_handle.local_addr(),
        upstream_cdp = %upstream.authority(),
        "browsesieve_ready"
    );

    wait_for_shutdown_signal().await;

    tracing::info!("browsesieve_shutting_down");
    egress_handle.shutdown().await;
    cdp_handle.shutdown().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(_) => None,
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression caught: CLI argument defaults and explicit flags must parse
    // cleanly without panics, matching the shared browsesieve CLI contract.
    #[test]
    fn cli_parses_defaults_and_explicit_flags() {
        let defaults = Cli::try_parse_from(["browsesieve"]).expect("default CLI args");
        assert!(defaults.config.is_none());
        assert_eq!(
            defaults.egress_listen,
            "127.0.0.1:8888".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            defaults.cdp_listen,
            "127.0.0.1:9222".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(defaults.upstream_cdp, "http://127.0.0.1:9223");

        let explicit = Cli::try_parse_from([
            "browsesieve",
            "--config",
            "/tmp/policy.yaml",
            "--egress-listen",
            "127.0.0.1:18888",
            "--cdp-listen",
            "127.0.0.1:19222",
            "--upstream-cdp",
            "ws://127.0.0.1:9223/devtools/browser/abc",
        ])
        .expect("explicit CLI args");
        assert_eq!(explicit.config, Some(PathBuf::from("/tmp/policy.yaml")));
        assert_eq!(explicit.egress_listen.port(), 18888);
        assert_eq!(explicit.cdp_listen.port(), 19222);
    }
}
