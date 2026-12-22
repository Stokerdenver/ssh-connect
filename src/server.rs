use std::sync::Arc;

use rmcp::{
    handler::server::router::tool::ToolRouter, handler::server::tool::ToolCallContext, model::*,
    service::RequestContext, tool_handler, RoleServer, ServerHandler,
};

use crate::broker::{self, BrokerEndpoint, Election};
use crate::state::ConnectionPool;
use crate::transport::SessionManager;

/// Live broker role. Held behind a mutex so a proxy can become the owner
/// after the previous owner exits, without dropping the stdio MCP session.
struct RoleState {
    /// Bumped every time the role is replaced. A watcher from an older link
    /// sees a mismatch and does nothing.
    generation: u64,
    kind: RoleKind,
}

#[derive(Clone)]
enum RoleKind {
    Owner,
    #[cfg(any(windows, unix))]
    Proxy(rmcp::Peer<rmcp::RoleClient>),
}

/// The MCP server struct. Must be Clone — every field is Arc-backed.
///
/// Two session registries coexist:
/// - [`pool`](Self::pool): exec-per-channel SSH connections for the server-ops
///   tools (`ssh_connect`/`ssh_exec`, all `vps_*`/`ubuntu_*` tools), which
///   capture exit codes and run SFTP.
/// - [`sessions`](Self::sessions): persistent interactive console sessions
///   (SSH PTY / Telnet / Serial) for the switch/console tools (`connect`,
///   `run_command`, `enable`, …).
#[derive(Clone)]
pub struct SshConnectServer {
    pub pool: ConnectionPool,
    pub sessions: SessionManager,
    endpoint: BrokerEndpoint,
    role: Arc<tokio::sync::Mutex<RoleState>>,
    /// One re-election at a time. Tool calls and the disconnect watcher share it.
    recover_lock: Arc<tokio::sync::Mutex<()>>,
    /// Watchers only send a generation here. A single supervisor task (spawned
    /// from `bootstrap_at`, not from `apply_election`) performs the re-election.
    /// Spawning that work from inside `apply_election` makes the future `!Send`:
    /// the spawned task would contain `apply_election` which contains the spawn.
    owner_lost_tx: tokio::sync::mpsc::UnboundedSender<u64>,
    owner_lost_rx: Arc<std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<u64>>>>,
    /// Cancels the accept loop and peer sessions of *this* process's broker
    /// listener. Not used for the stdio session. Process exit drops it.
    broker_cancel: tokio_util::sync::CancellationToken,
    pub(crate) tool_router: ToolRouter<SshConnectServer>,
}

impl SshConnectServer {
    fn build_router() -> ToolRouter<SshConnectServer> {
        Self::ssh_tool_router()
            + Self::ubuntu_tool_router()
            + Self::system_tool_router()
            + Self::file_tool_router()
            + Self::service_tool_router()
            + Self::database_tool_router()
            + Self::extras_tool_router()
            + Self::health_tool_router()
            + Self::session_tool_router()
            + Self::interactive_tool_router()
            + Self::switch_tool_router()
    }

    fn new(endpoint: BrokerEndpoint) -> Self {
        let (owner_lost_tx, owner_lost_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            pool: ConnectionPool::new(),
            sessions: SessionManager::new(),
            endpoint,
            role: Arc::new(tokio::sync::Mutex::new(RoleState {
                generation: 0,
                kind: RoleKind::Owner,
            })),
            recover_lock: Arc::new(tokio::sync::Mutex::new(())),
            owner_lost_tx,
            owner_lost_rx: Arc::new(std::sync::Mutex::new(Some(owner_lost_rx))),
            broker_cancel: tokio_util::sync::CancellationToken::new(),
            tool_router: Self::build_router(),
        }
    }

    /// Stop this process's broker listener and peer sessions.
    /// The MCP session itself is not cancelled here.
    pub(crate) fn shutdown_broker(&self) {
        self.broker_cancel.cancel();
    }

    /// Independent MCP server: own connection pool and session registry, no
    /// broker socket or named pipe. This is the default for stdio and for
    /// each Streamable HTTP session.
    pub fn standalone() -> Self {
        Self::new(BrokerEndpoint::Disabled)
    }

    /// Elect a broker role and build the server the stdio session will serve.
    /// Used only when `--broker` / `SSHCONNECT_BROKER` is set.
    pub async fn bootstrap() -> Self {
        Self::bootstrap_at(broker::default_endpoint()).await
    }

    pub(crate) async fn bootstrap_at(endpoint: BrokerEndpoint) -> Self {
        let server = Self::new(endpoint.clone());
        server.spawn_owner_lost_supervisor();
        let election =
            match tokio::time::timeout(broker::ELECTION_TIMEOUT, broker::elect(&endpoint)).await {
                Ok(election) => election,
                Err(_) => {
                    broker::notice(
                    "broker election timed out; running standalone so this MCP session can start.",
                );
                    Election::OwnerLocal
                }
            };
        server.apply_election(election).await;
        server
    }

    fn spawn_owner_lost_supervisor(&self) {
        let rx = self
            .owner_lost_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let Some(mut rx) = rx else {
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(generation) = rx.recv().await {
                me.on_owner_lost(generation).await;
            }
        });
    }

    async fn apply_election(&self, election: Election) {
        match election {
            Election::OwnerLocal => {
                let mut role = self.role.lock().await;
                role.generation = role.generation.wrapping_add(1);
                role.kind = RoleKind::Owner;
            }
            #[cfg(any(windows, unix))]
            Election::Owner(listener) => {
                {
                    let mut role = self.role.lock().await;
                    role.generation = role.generation.wrapping_add(1);
                    role.kind = RoleKind::Owner;
                }
                let me = self.clone();
                let cancel = self.broker_cancel.clone();
                tokio::spawn(async move {
                    broker::serve_owner(listener, me, cancel).await;
                });
            }
            #[cfg(any(windows, unix))]
            Election::Proxy(link) => {
                let generation = {
                    let mut role = self.role.lock().await;
                    role.generation = role.generation.wrapping_add(1);
                    role.kind = RoleKind::Proxy(link.peer);
                    role.generation
                };
                let tx = self.owner_lost_tx.clone();
                tokio::spawn(async move {
                    let _ = link.closed.await;
                    let _ = tx.send(generation);
                });
            }
        }
    }

    async fn on_owner_lost(&self, generation: u64) {
        {
            let role = self.role.lock().await;
            if role.generation != generation {
                return;
            }
            if !matches!(&role.kind, RoleKind::Proxy(_)) {
                return;
            }
        }
        self.recover_broker().await;
    }

    /// The owner connection dropped (or a forwarded call failed with a
    /// transport error). Elect again and keep this process's stdio session.
    async fn recover_broker(&self) {
        let _guard = self.recover_lock.lock().await;
        #[cfg(any(windows, unix))]
        {
            let peer = {
                let role = self.role.lock().await;
                match &role.kind {
                    RoleKind::Owner => return,
                    RoleKind::Proxy(peer) => peer.clone(),
                }
            };
            if !peer.is_transport_closed() {
                let peer2 = peer.clone();
                let _ = tokio::time::timeout(std::time::Duration::from_millis(400), async move {
                    while !peer2.is_transport_closed() {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                })
                .await;
            }
            {
                let role = self.role.lock().await;
                match &role.kind {
                    RoleKind::Owner => return,
                    // A concurrent recovery already installed a live link.
                    RoleKind::Proxy(current) if !current.is_transport_closed() => return,
                    RoleKind::Proxy(_) => {}
                }
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            return;
        }
        #[cfg(any(windows, unix))]
        {
            broker::notice(
                "broker owner disconnected; re-electing. Sessions that lived in the old owner are closed.",
            );
            let election = match tokio::time::timeout(
                broker::ELECTION_TIMEOUT,
                broker::elect(&self.endpoint),
            )
            .await
            {
                Ok(election) => election,
                Err(_) => {
                    broker::notice(
                            "broker re-election timed out; running standalone so this MCP session stays up.",
                        );
                    Election::OwnerLocal
                }
            };
            self.apply_election(election).await;
        }
    }

    async fn call_local(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let name = request.name.to_string();
        // A panic inside a tool used to abort the process in release builds
        // (`panic = "abort"`), which the MCP client shows as a dead server.
        let fut = std::panic::AssertUnwindSafe(
            self.tool_router
                .call(ToolCallContext::new(self, request, context)),
        );
        match futures_util::FutureExt::catch_unwind(fut).await {
            Ok(result) => result,
            Err(payload) => {
                let msg = panic_message(&payload);
                tracing::error!(tool = %name, "tool call panicked: {msg}");
                Err(ErrorData::internal_error(
                    format!("tool '{name}' panicked: {msg}"),
                    None,
                ))
            }
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Transport failures mean the owner is gone. An `McpError` is a normal tool
/// result from a live owner and must not trigger re-election.
#[cfg(any(windows, unix))]
fn is_broker_disconnect(err: &rmcp::ServiceError) -> bool {
    match err {
        rmcp::ServiceError::TransportSend(_) | rmcp::ServiceError::TransportClosed => true,
        rmcp::ServiceError::McpError(_)
        | rmcp::ServiceError::Cancelled { .. }
        | rmcp::ServiceError::Timeout { .. }
        | rmcp::ServiceError::UnexpectedResponse => false,
        other => {
            let msg = other.to_string();
            msg.contains("Transport") || msg.contains("closed")
        }
    }
}

/// Wire the composed tool_router into the MCP ServerHandler.
/// The macro generates call_tool(), list_tools(), and get_tool() using self.tool_router.
/// We provide get_info() manually so the macro skips auto-generation.
#[tool_handler(router = self.tool_router)]
impl ServerHandler for SshConnectServer {
    /// Broker-aware dispatch. An Owner runs the tool against its live
    /// connections; a Proxy forwards the whole `tools/call` to the owner over
    /// the named pipe so sessions are shared across all MCP clients.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let mut context = Some(context);
        for attempt in 0..2u8 {
            let forward = {
                let role = self.role.lock().await;
                match &role.kind {
                    RoleKind::Owner => None,
                    #[cfg(any(windows, unix))]
                    RoleKind::Proxy(peer) => Some(peer.clone()),
                }
            };
            match forward {
                None => {
                    let ctx = context.take().unwrap_or_else(|| {
                        // Unreachable: context is taken only on the local path,
                        // and the local path returns.
                        panic!("tool context already consumed");
                    });
                    return self.call_local(request, ctx).await;
                }
                #[cfg(any(windows, unix))]
                Some(peer) => match peer.call_tool(request.clone()).await {
                    Ok(result) => return Ok(result),
                    Err(e) if attempt == 0 && is_broker_disconnect(&e) => {
                        tracing::warn!(error = %e, "broker proxy call failed; re-electing");
                        self.recover_broker().await;
                        continue;
                    }
                    Err(e) => {
                        return Err(ErrorData::internal_error(
                            format!("broker proxy call failed: {e}"),
                            None,
                        ));
                    }
                },
            }
        }
        Err(ErrorData::internal_error(
            "broker proxy call failed after re-election",
            None,
        ))
    }

    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(
            ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(Implementation::new(
            "ssh-connect",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(
            "SSH-Connect: unified remote management over SSH, Telnet, and Serial. \
             Start with list_hosts: the user saves hosts (address, user, password/key, enable password) in \
             `ssh-connect ui`, and you connect to them by name without ever handling their passwords — \
             ssh_connect {host: <saved name>} for servers, connect {name: <saved name>} for switches/consoles \
             (login/enable then need no password). If a host is missing, ask the user to add it there rather \
             than to paste a password into the chat. Local file paths for transfers are relative to the user's \
             transfer folder. Two interaction styles share one session registry: \
             (1) Server ops — ssh_connect, then ssh_exec (exit codes), ssh_upload_file/ssh_download_file/ssh_list_files (SFTP), \
             vps_system_stats, vps_logs, vps_process, vps_file_read, vps_file_ops, vps_cron, \
             ubuntu_service_control, vps_nginx_config, ubuntu_nginx_control, ubuntu_update_packages, ubuntu_ssl_certificate, \
             ubuntu_website_deployment, ubuntu_ufw_firewall, ubuntu_mysql, vps_redis, vps_docker; \
             vps_health_check (one-call structured health battery — pair with the vps-health-report skill). \
             (2) Interactive console / network switches — connect (ssh|telnet|serial), then run_command/run_commands, \
             enable, login, expect_send, run_on_fleet; list_com_ports, list_hosts, switch_backup_config, switch_network_diagnostics. \
             Call ssh_disconnect / disconnect when done."
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(windows, unix))]
    #[test]
    fn disconnect_errors_are_not_tool_errors() {
        assert_eq!(panic_message(&"boom"), "boom");
        assert_eq!(panic_message(&"boom".to_string()), "boom");
        assert!(is_broker_disconnect(&rmcp::ServiceError::TransportClosed));
        assert!(!is_broker_disconnect(&rmcp::ServiceError::McpError(
            ErrorData::internal_error("tool failed", None),
        )));
        assert!(!is_broker_disconnect(
            &rmcp::ServiceError::UnexpectedResponse
        ));
    }

    async fn is_owner(server: &SshConnectServer) -> bool {
        matches!(&server.role.lock().await.kind, RoleKind::Owner)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_becomes_owner_when_owner_exits() {
        let path = std::env::temp_dir().join(format!(
            "ssh-connect-broker-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let endpoint = BrokerEndpoint::Unix(path.clone());
        let owner = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            SshConnectServer::bootstrap_at(endpoint.clone()),
        )
        .await
        .expect("owner election timed out");
        assert!(is_owner(&owner).await, "first instance is the owner");

        let proxy = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            SshConnectServer::bootstrap_at(endpoint.clone()),
        )
        .await
        .expect("proxy handshake timed out");
        assert!(!is_owner(&proxy).await, "second instance is a proxy");

        owner.broker_cancel.cancel();

        let became = tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                if is_owner(&proxy).await {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            became.unwrap_or(false),
            "proxy did not re-elect after the owner exited"
        );

        let third = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            SshConnectServer::bootstrap_at(endpoint.clone()),
        )
        .await
        .expect("third instance timed out");
        assert!(
            !is_owner(&third).await,
            "a later instance should attach to the new owner"
        );

        proxy.broker_cancel.cancel();
        third.broker_cancel.cancel();
        let _ = std::fs::remove_file(&path);
    }

    struct DummyTransport;

    #[async_trait::async_trait]
    impl crate::transport::Transport for DummyTransport {
        async fn write_all(&mut self, _data: &[u8]) -> crate::error::ToolResult<()> {
            Ok(())
        }

        async fn read_chunk(
            &mut self,
            _timeout: std::time::Duration,
        ) -> crate::error::ToolResult<Vec<u8>> {
            Ok(Vec::new())
        }

        async fn close(&mut self) -> crate::error::ToolResult<()> {
            Ok(())
        }

        fn protocol(&self) -> crate::transport::Protocol {
            crate::transport::Protocol::Telnet
        }
    }

    fn dummy_session(name: &str) -> crate::transport::Session {
        crate::transport::Session::new(
            name.to_string(),
            "127.0.0.1:9".to_string(),
            regex::Regex::new(crate::transport::DEFAULT_PROMPT).expect("prompt"),
            Box::new(DummyTransport),
        )
    }

    #[tokio::test]
    async fn concurrent_standalone_instances_keep_isolated_state() {
        let servers: Vec<_> = (0..4).map(|_| SshConnectServer::standalone()).collect();
        for server in &servers {
            assert!(is_owner(server).await, "standalone is always a local owner");
        }

        let started = std::time::Instant::now();
        let mut joins = Vec::new();
        for (i, server) in servers.iter().cloned().enumerate() {
            joins.push(tokio::spawn(async move {
                server
                    .sessions
                    .insert(dummy_session("shared-name"))
                    .await
                    .unwrap_or_else(|e| panic!("instance {i} insert failed: {e}"));
                server.sessions.list().await
            }));
        }
        for join in joins {
            let listed = join.await.expect("task");
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].name, "shared-name");
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "standalone startup and session insert must not wait on a broker"
        );

        servers[0]
            .sessions
            .remove("shared-name")
            .await
            .expect("disconnect on one instance");
        assert!(servers[0].sessions.list().await.is_empty());
        for server in &servers[1..] {
            let listed = server.sessions.list().await;
            assert_eq!(listed.len(), 1, "other instances keep their own session");
            assert_eq!(listed[0].name, "shared-name");
        }

        let again = servers[0]
            .sessions
            .insert(dummy_session("shared-name"))
            .await;
        assert!(
            again.is_ok(),
            "the disconnected instance can reuse the name"
        );
        let collision = servers[1]
            .sessions
            .insert(dummy_session("shared-name"))
            .await;
        assert!(
            collision.is_err(),
            "SessionExists stays inside one instance, not across instances"
        );
    }

    #[tokio::test]
    async fn standalone_instances_do_not_share_connection_pools() {
        let a = SshConnectServer::standalone();
        let b = SshConnectServer::standalone();
        let clone = a.clone();
        assert!(
            a.pool.shares_map_with(&clone.pool),
            "clones of one server share the pool, as HTTP --broker does"
        );
        assert!(
            !a.pool.shares_map_with(&b.pool),
            "a second standalone process must not share the first pool"
        );
    }

    #[tokio::test]
    async fn concurrent_standalone_stdio_initialize_is_fast() {
        use rmcp::ServiceExt;

        async fn initialize_one() -> String {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = SshConnectServer::standalone();
            tokio::spawn(async move {
                if let Ok(running) = server.serve(server_io).await {
                    let _ = running.waiting().await;
                }
            });
            let client = ().serve(client_io).await.expect("client handshake");
            let name = client
                .peer_info()
                .map(|info| info.server_info.name.to_string())
                .unwrap_or_default();
            let _ = client.cancel().await;
            name
        }

        let started = std::time::Instant::now();
        let (a, b, c) = tokio::join!(initialize_one(), initialize_one(), initialize_one());
        assert_eq!(a, "ssh-connect");
        assert_eq!(b, "ssh-connect");
        assert_eq!(c, "ssh-connect");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "parallel standalone initialize took {:?}",
            started.elapsed()
        );
    }
}
