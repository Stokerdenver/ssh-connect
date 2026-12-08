use anyhow::Result;
use rmcp::{ServiceExt, transport::stdio};
use std::net::IpAddr;
use tracing_subscriber::{EnvFilter, fmt};

mod broker;
mod config;
mod discovery;
mod error;
mod hostkeys;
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
      --port N      TCP port (default: a free port chosen by the OS)
      --no-browser  do not open a browser
  ssh-connect --version
  ssh-connect --help

With no arguments, a terminal opens the UI; a pipe starts the MCP server.
Logging goes to stderr (RUST_LOG=info). A failed tool call does not exit the process.";

enum Mode {
    Mcp,
    Ui(ui::UiOptions),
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

    if let Mode::Ui(opts) = parse_args()? {
        let rt = tokio::runtime::Handle::current();
        return tokio::task::spawn_blocking(move || ui::run(rt, opts)).await?;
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
            Mode::Mcp => panic!("expected ui mode"),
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
            Mode::Mcp => panic!("expected ui mode"),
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
}
