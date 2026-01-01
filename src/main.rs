#![forbid(unsafe_code)]
//! `browsesieve` standalone dual-chokepoint CLI binary.
//!
//! Supports:
//! - `browsesieve [run] [--config P] [--egress-listen A] [--cdp-listen A]
//!   [--upstream-cdp U] [--cdp-public-host H] [--profile default|playwright]
//!   [--log-format jsonl|tty] [--resolve H=IP]...`: runs both the local
//!   HTTP/CONNECT egress firewall and unified `/json/*` + CDP WebSocket proxy,
//!   routing all structured logs and `browsesieve_ready` strictly to `stderr`
//!   so `stdout` remains 100% clean for MCP JSON-RPC framing.
//! - `browsesieve test [--json]`: runs the self-contained in-process 3-exploit
//!   red-team self-test suite, printing a pass/fail matrix or JSON report to
//!   `stdout` and exiting `0` iff all 3 exploits are deterministically blocked.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use browsesieve::{
    run_redteam_suite, validate_public_authority, CdpHook, CdpProxy, EgressOptions, EgressProxy,
    HostResolveRule, HostResolver, OverrideHostResolver, PolicyConfig, SessionFirewall,
    SystemHostResolver, TracingAuditSink, UpstreamCdp, WebhookClient,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

/// Built-in baseline policy profile used when `--config` is omitted (DD-03).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum CliProfile {
    /// Strict zero-config baseline blocking all 4 CDP escape methods (including
    /// `Browser.setDownloadBehavior`).
    #[default]
    Default,
    /// Playwright-compatible profile blocking 3 non-bootstrap escape methods so
    /// `chromium.connectOverCDP()` default-context initialization succeeds.
    Playwright,
}

/// Structured audit/lifecycle log format written exclusively to `stderr` (INV-08).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    /// Machine-readable JSON Lines on `stderr` (default).
    #[default]
    Jsonl,
    /// Human-readable compact log lines on `stderr`.
    Tty,
}

/// Arguments shared by bare `browsesieve [flags]` and `browsesieve run [flags]`.
#[derive(Debug, Clone, Args)]
struct RunArgs {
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

    /// Optional public `host[:port]` advertised in rewritten `/json/*` WebSocket URLs
    /// when binding `--cdp-listen` to `0.0.0.0` or `[::]` (DD-05).
    #[arg(long)]
    cdp_public_host: Option<String>,

    /// Built-in policy profile used when `--config` is omitted (`default` | `playwright`).
    #[arg(long, value_enum, default_value_t = CliProfile::Default)]
    profile: CliProfile,

    /// Structured log format written strictly to `stderr` (`jsonl` | `tty`).
    #[arg(long, value_enum, default_value_t = LogFormat::Jsonl)]
    log_format: LogFormat,

    /// Repeatable static DNS override `<host_or_suffix>=<ip>` (e.g. `.test=127.0.0.1`);
    /// resolved addresses still pass unmodified SSRF and self-port validation (INV-05).
    #[arg(long = "resolve", value_name = "HOST=IP")]
    resolve: Vec<String>,
}

/// Arguments for `browsesieve test`.
#[derive(Debug, Clone, Args)]
struct TestArgs {
    /// Output machine-readable JSON report to `stdout`.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Start the dual-chokepoint egress and CDP firewall proxy.
    Run(RunArgs),
    /// Execute the built-in 3-exploit red-team self-test suite.
    Test(TestArgs),
}

/// Deterministic dual-chokepoint Same-Origin Policy & egress firewall for browser agents.
#[derive(Debug, Parser)]
#[command(
    name = "browsesieve",
    version,
    about,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[command(flatten)]
    run_args: RunArgs,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Test(test_args)) => run_test(test_args).await,
        Some(Commands::Run(run_args)) => run_proxy_cli(run_args).await,
        None => run_proxy_cli(cli.run_args).await,
    }
}

fn init_stderr_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Jsonl => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .json()
                .with_env_filter(filter)
                .with_current_span(false)
                .with_span_list(false)
                .init();
        }
        LogFormat::Tty => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .compact()
                .with_env_filter(filter)
                .init();
        }
    }
}

async fn run_test(args: TestArgs) -> ExitCode {
    let report = run_redteam_suite().await;
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("browsesieve test serialization error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", report.render_table());
    }
    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn run_proxy_cli(args: RunArgs) -> ExitCode {
    init_stderr_tracing(args.log_format);
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            tracing::error!(error = %msg, "browsesieve_startup_failed");
            eprintln!("browsesieve error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: RunArgs) -> Result<(), String> {
    let config = match &args.config {
        Some(path) => PolicyConfig::from_yaml_file(path)
            .map_err(|e| format!("failed to load config '{}': {e}", path.display()))?,
        None => match args.profile {
            CliProfile::Default => PolicyConfig::default(),
            CliProfile::Playwright => PolicyConfig::playwright_profile(),
        },
    };
    config
        .validate()
        .map_err(|e| format!("invalid policy configuration: {e}"))?;

    let upstream = UpstreamCdp::from_url(&args.upstream_cdp)
        .map_err(|e| format!("invalid --upstream-cdp '{}': {e}", args.upstream_cdp))?;

    if let Some(ref raw_pub) = args.cdp_public_host {
        validate_public_authority(raw_pub, Some(1))
            .map_err(|e| format!("invalid --cdp-public-host: {e}"))?;
    }

    let mut resolve_rules = Vec::with_capacity(args.resolve.len());
    for raw_rule in &args.resolve {
        let parsed = HostResolveRule::parse(raw_rule).map_err(|e| e.to_string())?;
        resolve_rules.push(parsed);
    }

    if args.egress_listen.port() != 0 && args.egress_listen == args.cdp_listen {
        return Err(format!(
            "--egress-listen and --cdp-listen must not bind the same socket address ({})",
            args.egress_listen
        ));
    }

    let resolver: Arc<dyn HostResolver> = if resolve_rules.is_empty() {
        Arc::new(SystemHostResolver)
    } else {
        Arc::new(OverrideHostResolver::new(
            resolve_rules,
            Arc::new(SystemHostResolver),
        ))
    };

    let config = Arc::new(config);
    let audit = Arc::new(TracingAuditSink);

    // Pre-register known local self-ports (including loopback upstream CDP port)
    // before binding so static webhook self-recursion fails closed immediately.
    let mut initial_self_ports = HashSet::new();
    if args.egress_listen.port() != 0 {
        initial_self_ports.insert(args.egress_listen.port());
    }
    if args.cdp_listen.port() != 0 {
        initial_self_ports.insert(args.cdp_listen.port());
    }
    if upstream.is_loopback() {
        initial_self_ports.insert(upstream.port);
    }

    let webhook: Option<Arc<WebhookClient>> = if config.webhook.enabled {
        let client = WebhookClient::with_resolver(
            config.webhook.clone(),
            initial_self_ports.clone(),
            Arc::clone(&resolver),
            audit.clone(),
        )
        .map_err(|e| format!("invalid webhook configuration: {e}"))?;
        Some(Arc::new(client))
    } else {
        None
    };

    let firewall = Arc::new(SessionFirewall::with_webhook(
        Arc::clone(&config),
        audit.clone(),
        webhook.clone(),
    ));

    let cdp_handle = CdpProxy::start_with_public_host(
        args.cdp_listen,
        upstream.clone(),
        args.cdp_public_host.clone(),
        Arc::clone(&config),
        Arc::clone(&firewall) as Arc<dyn CdpHook>,
        audit.clone(),
    )
    .await
    .map_err(|e| e.to_string())?;

    let mut egress_self_ports = vec![cdp_handle.local_addr().port()];
    if upstream.is_loopback() {
        egress_self_ports.push(upstream.port);
    }
    if let Some(ref wh) = webhook {
        wh.register_self_port(cdp_handle.local_addr().port());
    }

    let egress_opts = EgressOptions {
        resolver,
        self_ports: egress_self_ports,
        hook: firewall,
        audit,
    };

    let egress_handle =
        match EgressProxy::start(args.egress_listen, Arc::clone(&config), egress_opts).await {
            Ok(h) => h,
            Err(e) => {
                cdp_handle.shutdown().await;
                return Err(e.to_string());
            }
        };

    if let Some(ref wh) = webhook {
        wh.register_self_port(egress_handle.local_addr().port());
    }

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

    // Regression caught (INV-06): Bare flagless `browsesieve` and `browsesieve --config ...`
    // must continue defaulting to `run` with exact M1/M2 defaults.
    #[test]
    fn cli_parses_bare_defaults_and_explicit_flags() {
        let defaults = Cli::try_parse_from(["browsesieve"]).expect("default CLI args");
        assert!(defaults.command.is_none());
        assert!(defaults.run_args.config.is_none());
        assert_eq!(defaults.run_args.profile, CliProfile::Default);
        assert_eq!(defaults.run_args.log_format, LogFormat::Jsonl);
        assert!(defaults.run_args.cdp_public_host.is_none());
        assert!(defaults.run_args.resolve.is_empty());
        assert_eq!(
            defaults.run_args.egress_listen,
            "127.0.0.1:8888".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            defaults.run_args.cdp_listen,
            "127.0.0.1:9222".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(defaults.run_args.upstream_cdp, "http://127.0.0.1:9223");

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
        .expect("explicit bare CLI args");
        assert!(explicit.command.is_none());
        assert_eq!(
            explicit.run_args.config,
            Some(PathBuf::from("/tmp/policy.yaml"))
        );
        assert_eq!(explicit.run_args.egress_listen.port(), 18888);
        assert_eq!(explicit.run_args.cdp_listen.port(), 19222);
    }

    // Regression caught: `browsesieve run` parses all M3 flags (--profile,
    // --log-format, --cdp-public-host, repeatable --resolve) and `browsesieve test [--json]`
    // dispatches cleanly without conflicting with default values.
    #[test]
    fn cli_parses_run_and_test_subcommands() {
        let run_cli = Cli::try_parse_from([
            "browsesieve",
            "run",
            "--egress-listen",
            "0.0.0.0:8888",
            "--cdp-listen",
            "0.0.0.0:9222",
            "--upstream-cdp",
            "http://chromium:9223",
            "--cdp-public-host",
            "browsesieve:9222",
            "--profile",
            "playwright",
            "--log-format",
            "tty",
            "--resolve",
            ".test=127.0.0.1",
            "--resolve",
            "127.0.0.1.nip.io=127.0.0.1",
        ])
        .expect("run subcommand");
        let Some(Commands::Run(run_args)) = run_cli.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(run_args.profile, CliProfile::Playwright);
        assert_eq!(run_args.log_format, LogFormat::Tty);
        assert_eq!(
            run_args.cdp_public_host.as_deref(),
            Some("browsesieve:9222")
        );
        assert_eq!(
            run_args.resolve,
            vec![".test=127.0.0.1", "127.0.0.1.nip.io=127.0.0.1"]
        );

        let test_plain = Cli::try_parse_from(["browsesieve", "test"]).expect("test subcommand");
        assert!(matches!(
            test_plain.command,
            Some(Commands::Test(TestArgs { json: false }))
        ));

        let test_json =
            Cli::try_parse_from(["browsesieve", "test", "--json"]).expect("test --json");
        assert!(matches!(
            test_json.command,
            Some(Commands::Test(TestArgs { json: true }))
        ));

        // Conflicting top-level run flag + subcommand must fail closed.
        assert!(Cli::try_parse_from(["browsesieve", "--profile", "playwright", "test"]).is_err());
    }
}
