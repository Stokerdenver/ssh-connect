use anyhow::Result;
use rmcp::{ServiceExt, transport::stdio};
use std::net::IpAddr;
use tracing_subscriber::{EnvFilter, fmt};

mod broker;
mod config;
mod discovery;
mod error;
mod hostkeys;
mod http_guard;
mod mcp_http;
mod paths;
mod secrets;
mod server;
mod ssh_config;
mod state;
mod tools;
mod transport;
mod ui;
#[cfg(any(windows, ssh_connect_wincheck))]
mod winsec;

use server::SshConnectServer;

const USAGE: &str = "\
SSH-Connect — MCP server for SSH / Telnet / Serial

Usage:
  ssh-connect
      run the MCP server on stdio (what MCP clients launch)
  ssh-connect ui [--bind ADDR] [--port N] [--no-browser]
      open the local page for managing saved hosts
      --bind ADDR   listen address (default 127.0.0.1). --host is the same flag.
                    0.0.0.0 listens on every interface; the page token is a password.
                    This is the hosts page only. It does not speak MCP.
      --port N      TCP port (default: a free port chosen by the OS)
      --no-browser  do not open a browser
  ssh-connect mcp-http [--bind ADDR] [--port N] [--token TOKEN]
                       [--tls-cert FILE --tls-key FILE]
      serve MCP over Streamable HTTP so a client on another machine can connect
      --bind ADDR      listen address (default 127.0.0.1). --host is the same flag.
      --port N         TCP port (default 8080). The URL stays stable for clients.
      --token TOKEN    bearer token, treated as a password. Or set SSHCONNECT_MCP_TOKEN.
                       If neither is set, a random token is printed once to stderr.
                       Prefer the environment variable: --token is visible in the process list.
      --tls-cert FILE  PEM certificate (required when --bind is not loopback)
      --tls-key FILE   unencrypted PEM private key (required together with --tls-cert)
      Endpoint: http://<host>:<port>/mcp   (https:// when TLS is configured)
      Header:   Authorization: Bearer <token>
      Plain HTTP is only allowed on a loopback address (127.0.0.1, ::1, and the
      rest of 127.0.0.0/8). Any other address refuses to start without TLS.
      The hosts page is still `ssh-connect ui`. This command does not serve it.
  ssh-connect --version
  ssh-connect --help

With no arguments, a terminal opens the UI; a pipe starts the MCP server on stdio.
Logging goes to stderr (RUST_LOG=info). A failed tool call does not exit the process.";

enum Mode {
    Mcp,
    Ui(ui::UiOptions),
    McpHttp(mcp_http::McpHttpOptions),
}

fn parse_bind(s: &str) -> Result<IpAddr> {
    if s.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    s.parse().map_err(|_| {
        anyhow::anyhow!("invalid bind address '{s}' (use an IP, for example 127.0.0.1 or 0.0.0.0)")
    })
}

fn parse_args() -> Result<Mode> {
    use std::io::IsTerminal;
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None if std::io::stdin().is_terminal() => Ok(Mode::Ui(parse_ui_args(&[])?)),
        None => Ok(Mode::Mcp),
        _ => parse_args_from(&args),
    }
}

fn parse_args_from(args: &[String]) -> Result<Mode> {
    match args.first().map(String::as_str) {
        None => Ok(Mode::Mcp),
        Some("ui") => Ok(Mode::Ui(parse_ui_args(&args[1..])?)),
        Some("mcp-http") => Ok(Mode::McpHttp(parse_mcp_http_args(&args[1..])?)),
        Some("--version") | Some("-V") => {
            println!("ssh-connect {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some("--help") | Some("-h") | Some("help") => {
            println!("{USAGE}");
            std::process::exit(0);
        }
        Some(other) => anyhow::bail!("unknown argument '{other}'\n\n{USAGE}"),
    }
}

fn parse_ui_args(rest: &[String]) -> Result<ui::UiOptions> {
    let mut opts = ui::UiOptions::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                let v = it.next().ok_or_else(|| anyhow::anyhow!("--port needs a value"))?;
                opts.port = v.parse().map_err(|_| anyhow::anyhow!("invalid port '{v}'"))?;
            }
            "--bind" | "--host" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--bind needs an address"))?;
                opts.bind = parse_bind(v)?;
            }
            "--no-browser" => opts.open_browser = false,
            other => anyhow::bail!("unknown option '{other}'\n\n{USAGE}"),
        }
    }
    Ok(opts)
}

fn parse_mcp_http_args(rest: &[String]) -> Result<mcp_http::McpHttpOptions> {
    let mut opts = mcp_http::McpHttpOptions::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--port needs a value"))?;
                opts.port = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid port '{v}'"))?;
            }
            "--bind" | "--host" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--bind needs an address"))?;
                opts.bind = parse_bind(v)?;
            }
            "--token" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--token needs a value"))?;
                if v.is_empty() {
                    anyhow::bail!("--token must not be empty");
                }
                opts.token = Some(v.clone());
            }
            "--tls-cert" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--tls-cert needs a path"))?;
                opts.tls_cert = Some(std::path::PathBuf::from(v));
            }
            "--tls-key" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--tls-key needs a path"))?;
                opts.tls_key = Some(std::path::PathBuf::from(v));
            }
            other => anyhow::bail!("unknown option '{other}'\n\n{USAGE}"),
        }
    }
    Ok(opts)
}

fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // tracing may already be shut down; writeln never panics on EPIPE.
        let mut err = std::io::stderr().lock();
        let _ = std::io::Write::write_fmt(&mut err, format_args!("ssh-connect: panic: {info}\n"));
        default(info);
    }));
}

#[tokio::main]
async fn main() -> Result<()> {
    // MCP uses stdout for JSON-RPC — all logging must go to stderr.
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    install_panic_hook();

    match parse_args()? {
        Mode::Ui(opts) => {
            let rt = tokio::runtime::Handle::current();
            return tokio::task::spawn_blocking(move || ui::run(rt, opts)).await?;
        }
        Mode::McpHttp(opts) => return mcp_http::run(opts).await,
        Mode::Mcp => {}
    }

    tracing::info!("Starting SSH-Connect MCP Server");

    // Elect a broker role so multiple instances share one set of live sessions.
    // If this process is a proxy and the owner later exits, it re-elects in
    // place; the stdio session stays up. See `broker`.
    let server = SshConnectServer::bootstrap().await;

    let service = server
        .serve(stdio())
        .await
        .inspect_err(|e| tracing::error!("Server error: {:?}", e))?;

    // A client closing stdin ends *this* process. That is a disconnect of
    // this client, not a crash. Other clients re-elect among themselves.
    // `waiting` returns Err only when the serve task itself panics.
    match service.waiting().await {
        Ok(reason) => {
            tracing::info!(?reason, "MCP session ended");
            Ok(())
        }
        Err(e) => {
            tracing::error!(error = %e, "MCP serve task panicked");
            Err(e.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn ui_bind_and_port_parse() {
        let mode = parse_args_from(&args(&[
            "ui",
            "--bind",
            "0.0.0.0",
            "--port",
            "8787",
            "--no-browser",
        ]))
        .unwrap();
        match mode {
            Mode::Ui(opts) => {
                assert_eq!(opts.bind, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                assert_eq!(opts.port, 8787);
                assert!(!opts.open_browser);
            }
            Mode::Mcp | Mode::McpHttp(_) => panic!("expected ui mode"),
        }
    }

    #[test]
    fn ui_defaults_are_loopback() {
        let mode = parse_args_from(&args(&["ui"])).unwrap();
        match mode {
            Mode::Ui(opts) => {
                assert_eq!(opts.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(opts.port, 0);
                assert!(opts.open_browser);
            }
            Mode::Mcp | Mode::McpHttp(_) => panic!("expected ui mode"),
        }
    }

    #[test]
    fn localhost_bind_is_loopback() {
        assert_eq!(
            parse_bind("localhost").unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_bind("::1").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn rejects_unknown_ui_flag() {
        let err = match parse_args_from(&args(&["ui", "--listen"])) {
            Err(e) => e,
            Ok(_) => panic!("expected --listen to be rejected"),
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown option"));
        assert!(msg.contains("--bind"));
    }

    #[test]
    fn mcp_http_bind_port_token_and_tls_parse() {
        let mode = parse_args_from(&args(&[
            "mcp-http",
            "--host",
            "0.0.0.0",
            "--port",
            "8443",
            "--token",
            "test-token-0123456789",
            "--tls-cert",
            "cert.pem",
            "--tls-key",
            "key.pem",
        ]))
        .unwrap();
        match mode {
            Mode::McpHttp(opts) => {
                assert_eq!(opts.bind, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                assert_eq!(opts.port, 8443);
                assert_eq!(opts.token.as_deref(), Some("test-token-0123456789"));
                assert_eq!(
                    opts.tls_cert.as_deref(),
                    Some(std::path::Path::new("cert.pem"))
                );
                assert_eq!(
                    opts.tls_key.as_deref(),
                    Some(std::path::Path::new("key.pem"))
                );
            }
            Mode::Mcp | Mode::Ui(_) => panic!("expected mcp-http mode"),
        }
    }

    #[test]
    fn mcp_http_defaults_are_loopback_on_8080() {
        let mode = parse_args_from(&args(&["mcp-http"])).unwrap();
        match mode {
            Mode::McpHttp(opts) => {
                assert_eq!(opts.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(opts.port, 8080);
                assert!(opts.token.is_none());
                assert!(opts.tls_cert.is_none());
                assert!(opts.tls_key.is_none());
            }
            Mode::Mcp | Mode::Ui(_) => panic!("expected mcp-http mode"),
        }
    }

    #[test]
    fn mcp_http_rejects_ui_flag_and_empty_token() {
        let err = match parse_args_from(&args(&["mcp-http", "--no-browser"])) {
            Err(e) => e,
            Ok(_) => panic!("expected --no-browser to be rejected"),
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown option"), "{msg}");
        assert!(msg.contains("mcp-http"), "{msg}");

        let err = match parse_args_from(&args(&["mcp-http", "--token"])) {
            Err(e) => e,
            Ok(_) => panic!("expected --token without a value to be rejected"),
        };
        assert!(format!("{err:#}").contains("--token needs a value"));

        let err = match parse_args_from(&args(&["ui", "--token", "secret"])) {
            Err(e) => e,
            Ok(_) => panic!("ui must not accept --token"),
        };
        assert!(format!("{err:#}").contains("unknown option"));
    }

    #[test]
    fn no_args_stays_stdio_for_a_pipe() {
        assert!(matches!(parse_args_from(&[]), Ok(Mode::Mcp)));
    }
}
