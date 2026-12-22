//! Optional single-owner broker so multiple `ssh-connect --broker` instances
//! can share exclusive resources like a serial port.
//!
//! Default stdio and `mcp-http` runs are standalone: each process keeps its
//! own sessions and never opens this endpoint. Pass `--broker` (or set
//! `SSHCONNECT_BROKER=1`) to opt in.
//!
//! On startup each broker instance tries to own a per-machine rendezvous endpoint:
//! - **Windows:** a named pipe (`\\.\pipe\ssh-connect-broker-v1`).
//! - **Unix (Linux/macOS):** a Unix domain socket under `$XDG_RUNTIME_DIR`
//!   (falling back to the temp dir), e.g. `ssh-connect-broker-v1.sock`.
//!
//! The winner is the **owner**: it holds the real connection registries (all
//! live SSH/Telnet/serial sessions and COM ports) and serves the endpoint to
//! peers. Each connecting peer gets a full MCP server bound to the *same*
//! Arc-backed state, so `connect` in one client and `run_command` from another
//! operate on the same device. The losers are **proxies**: they open the
//! endpoint as an MCP *client* and the stdio-facing server forwards every
//! `tools/call` to the owner. Tool *schemas* are identical across processes
//! (same binary), so `tools/list` is always answered locally.
//!
//! When the owner process exits, each proxy's link drops. The proxy elects
//! again (becomes the new owner, or attaches to whichever peer won) without
//! exiting its own stdio session, so the MCP client does not have to be
//! reconnected by hand. Sessions that lived only in the dead owner are gone.
//!
//! On a platform with neither transport, every instance is a standalone owner.

use crate::server::SshConnectServer;

#[cfg(windows)]
pub const DEFAULT_PIPE: &str = r"\\.\pipe\ssh-connect-broker-v1";

/// Handshake with a live owner must finish quickly. A hung owner used to
/// stall every later MCP client on the machine.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Whole election, including attach retries. Startup must not block forever.
pub const ELECTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Where this process campaigns for ownership. Tests pass a private endpoint
/// so they do not collide with a broker on the machine.
#[derive(Clone, Debug)]
pub enum BrokerEndpoint {
    /// Standalone process: do not bind or attach.
    Disabled,
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    #[cfg(windows)]
    Pipe(String),
    #[cfg(not(any(unix, windows)))]
    Local,
}

pub fn default_endpoint() -> BrokerEndpoint {
    #[cfg(unix)]
    {
        BrokerEndpoint::Unix(socket_path())
    }
    #[cfg(windows)]
    {
        BrokerEndpoint::Pipe(DEFAULT_PIPE.to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        BrokerEndpoint::Local
    }
}

/// The outcome of broker election.
pub enum Election {
    /// Standalone owner with no cross-process sharing (no broker transport,
    /// or the endpoint belongs to a different OS user).
    OwnerLocal,
    /// This instance owns the broker; carries the platform listener so the
    /// accept loop can be spawned once the server is built.
    #[cfg(any(windows, unix))]
    Owner(OwnerListener),
    /// This instance forwards tool calls to an existing owner.
    #[cfg(any(windows, unix))]
    Proxy(ProxyLink),
}

/// Client half of a broker connection, plus a signal that fires when it drops.
#[cfg(any(windows, unix))]
pub struct ProxyLink {
    pub peer: rmcp::Peer<rmcp::RoleClient>,
    /// Resolves when the owner connection ends (clean close or crash).
    pub closed: tokio::sync::oneshot::Receiver<()>,
}

/// Opaque wrapper over the platform's accept endpoint.
#[cfg(windows)]
pub struct OwnerListener {
    name: String,
    server: tokio::net::windows::named_pipe::NamedPipeServer,
}
#[cfg(unix)]
pub struct OwnerListener(tokio::net::UnixListener);

/// Line on stderr that ignores a broken pipe. `eprintln!` panics on EPIPE,
/// which under a release profile would take the MCP process down when a client
/// closes the log stream.
pub(crate) fn notice(msg: &str) {
    tracing::warn!("{msg}");
    let mut err = std::io::stderr().lock();
    let _ = std::io::Write::write_fmt(&mut err, format_args!("ssh-connect: {msg}\n"));
}

pub async fn elect(endpoint: &BrokerEndpoint) -> Election {
    match endpoint {
        BrokerEndpoint::Disabled => Election::OwnerLocal,
        #[cfg(unix)]
        BrokerEndpoint::Unix(path) => elect_unix(path).await,
        #[cfg(windows)]
        BrokerEndpoint::Pipe(name) => elect_pipe(name).await,
        #[cfg(not(any(unix, windows)))]
        BrokerEndpoint::Local => Election::OwnerLocal,
    }
}

#[cfg(any(windows, unix))]
enum Attach {
    Proxy(ProxyLink),
    /// Endpoint exists but is served by another OS user. Do not replace it.
    Foreign,
    Absent,
}

/// Complete the MCP client handshake to the owner over any duplex stream.
/// The running client task stays alive until the owner connection ends, then
/// signals [`ProxyLink::closed`].
#[cfg(any(windows, unix))]
async fn handshake_client<S>(stream: S) -> Option<ProxyLink>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    use rmcp::ServiceExt;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, ().serve(stream)).await {
        Ok(Ok(running)) => {
            let peer = running.peer().clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let _ = running.waiting().await;
                let _ = tx.send(());
            });
            Some(ProxyLink { peer, closed: rx })
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "ssh-connect: proxy handshake to owner failed");
            None
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = HANDSHAKE_TIMEOUT.as_millis() as u64,
                "ssh-connect: proxy handshake to owner timed out"
            );
            None
        }
    }
}

// ---- Windows: named-pipe broker -------------------------------------------

#[cfg(windows)]
async fn elect_pipe(name: &str) -> Election {
    use tokio::net::windows::named_pipe::ServerOptions;

    match ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(name)
    {
        Ok(server) => {
            tracing::info!(
                pipe = name,
                "ssh-connect: BROKER OWNER (holds devices, serves peers)"
            );
            Election::Owner(OwnerListener {
                name: name.to_string(),
                server,
            })
        }
        Err(_) => match attach_pipe(name).await {
            Attach::Proxy(link) => {
                tracing::info!(pipe = name, "ssh-connect: PROXY to existing broker");
                Election::Proxy(link)
            }
            Attach::Foreign => Election::OwnerLocal,
            Attach::Absent => bind_pipe_or_attach(name).await,
        },
    }
}

#[cfg(windows)]
async fn bind_pipe_or_attach(name: &str) -> Election {
    use tokio::net::windows::named_pipe::ServerOptions;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        match ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(name)
        {
            Ok(server) => {
                tracing::info!(
                    pipe = name,
                    "ssh-connect: BROKER OWNER (holds devices, serves peers)"
                );
                return Election::Owner(OwnerListener {
                    name: name.to_string(),
                    server,
                });
            }
            Err(_) => match attach_pipe(name).await {
                Attach::Proxy(link) => {
                    tracing::info!(pipe = name, "ssh-connect: PROXY to existing broker");
                    return Election::Proxy(link);
                }
                Attach::Foreign => return Election::OwnerLocal,
                Attach::Absent => {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            },
        }
    }
    tracing::warn!("ssh-connect: no broker reachable; running standalone owner");
    Election::OwnerLocal
}

#[cfg(windows)]
async fn attach_pipe(name: &str) -> Attach {
    use tokio::net::windows::named_pipe::ClientOptions;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if let Ok(client) = ClientOptions::new().open(name) {
            use std::os::windows::io::AsRawHandle;
            if !crate::winsec::pipe_server_is_current_user(client.as_raw_handle() as _) {
                tracing::warn!(
                    pipe = name,
                    "ssh-connect: broker pipe is owned by another account; running standalone"
                );
                return Attach::Foreign;
            }
            if let Some(link) = handshake_client(client).await {
                return Attach::Proxy(link);
            }
            // Handshake failed — owner may be exiting. Retry, then let the
            // caller create the pipe.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            continue;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Attach::Absent
}

#[cfg(windows)]
pub async fn serve_owner(
    listener: OwnerListener,
    owner: SshConnectServer,
    cancel: tokio_util::sync::CancellationToken,
) {
    use rmcp::ServiceExt;
    use tokio::net::windows::named_pipe::ServerOptions;

    let name = listener.name;
    let mut server = listener.server;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::info!("broker: owner listener stopped");
                break;
            }
            connected = server.connect() => {
                if let Err(e) = connected {
                    tracing::warn!(error = %e, "broker: pipe accept failed");
                    break;
                }
                let next = match ServerOptions::new().reject_remote_clients(true).create(&name) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(error = %e, "broker: could not create next pipe instance");
                        break;
                    }
                };
                let conn = std::mem::replace(&mut server, next);
                let peer_server = owner.clone();
                let peer_cancel = cancel.child_token();
                tokio::spawn(async move {
                    match peer_server.serve_with_ct(conn, peer_cancel).await {
                        Ok(running) => {
                            let _ = running.waiting().await;
                        }
                        Err(e) => tracing::warn!(error = %e, "broker: peer service ended"),
                    }
                });
            }
        }
    }
}

// ---- Unix (Linux/macOS): domain-socket broker -----------------------------

#[cfg(unix)]
fn socket_path() -> std::path::PathBuf {
    // Prefer the per-user runtime dir; fall back to a per-user name in the temp
    // dir so distinct users don't collide on a shared /tmp.
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            return std::path::Path::new(&dir).join("ssh-connect-broker-v1.sock");
        }
    }
    let user = std::env::var("USER").unwrap_or_else(|_| "default".to_string());
    std::env::temp_dir().join(format!("ssh-connect-broker-v1-{user}.sock"))
}

#[cfg(unix)]
async fn elect_unix(path: &std::path::Path) -> Election {
    match attach_unix(path).await {
        Attach::Proxy(link) => {
            tracing::info!(socket = %path.display(), "ssh-connect: PROXY to existing broker");
            return Election::Proxy(link);
        }
        Attach::Foreign => return Election::OwnerLocal,
        Attach::Absent => {}
    }
    // No live owner. Clear a stale socket file left by a crashed owner, then
    // bind. Several proxies re-elect at once when the owner dies; if bind loses
    // the race, attach to whoever won instead of unlinking their socket.
    let _ = std::fs::remove_file(path);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        match tokio::net::UnixListener::bind(path) {
            Ok(listener) => {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                tracing::info!(socket = %path.display(), "ssh-connect: BROKER OWNER (holds devices, serves peers)");
                return Election::Owner(OwnerListener(listener));
            }
            Err(_) => match attach_unix(path).await {
                Attach::Proxy(link) => {
                    tracing::info!(socket = %path.display(), "ssh-connect: PROXY to existing broker");
                    return Election::Proxy(link);
                }
                Attach::Foreign => return Election::OwnerLocal,
                Attach::Absent => {
                    // Stale file (nothing listening). Remove it once and retry.
                    let _ = std::fs::remove_file(path);
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            },
        }
    }
    tracing::warn!("ssh-connect: no broker reachable; running standalone owner");
    Election::OwnerLocal
}

#[cfg(unix)]
async fn attach_unix(path: &std::path::Path) -> Attach {
    let Ok(stream) = tokio::net::UnixStream::connect(path).await else {
        return Attach::Absent;
    };
    if !peer_is_current_user(&stream) {
        tracing::warn!(
            socket = %path.display(),
            "ssh-connect: broker socket owned by another user; running standalone"
        );
        return Attach::Foreign;
    }
    if let Some(link) = handshake_client(stream).await {
        return Attach::Proxy(link);
    }
    // Connected, but the handshake failed (owner is probably exiting).
    // Retry a few times before the caller replaces the socket.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let Ok(stream) = tokio::net::UnixStream::connect(path).await else {
            return Attach::Absent;
        };
        if !peer_is_current_user(&stream) {
            return Attach::Foreign;
        }
        if let Some(link) = handshake_client(stream).await {
            return Attach::Proxy(link);
        }
    }
    Attach::Absent
}

#[cfg(unix)]
fn peer_is_current_user(stream: &tokio::net::UnixStream) -> bool {
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    stream.peer_cred().map(|c| c.uid() == me).unwrap_or(false)
}

#[cfg(unix)]
pub async fn serve_owner(
    listener: OwnerListener,
    owner: SshConnectServer,
    cancel: tokio_util::sync::CancellationToken,
) {
    use rmcp::ServiceExt;

    let listener = listener.0;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::info!("broker: owner listener stopped");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        if !peer_is_current_user(&stream) {
                            tracing::warn!("broker: rejected a connection from another user");
                            continue;
                        }
                        let peer_server = owner.clone();
                        let peer_cancel = cancel.child_token();
                        tokio::spawn(async move {
                            match peer_server.serve_with_ct(stream, peer_cancel).await {
                                Ok(running) => {
                                    let _ = running.waiting().await;
                                }
                                Err(e) => tracing::warn!(error = %e, "broker: peer service ended"),
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "broker: socket accept failed");
                        break;
                    }
                }
            }
        }
    }
}
