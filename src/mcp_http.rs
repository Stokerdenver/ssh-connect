//! `ssh-connect mcp-http` — MCP over Streamable HTTP.
//!
//! This is a different command from `ssh-connect ui`. The UI serves the
//! saved-hosts page. This command serves the MCP protocol so a client on
//! another machine can connect.
//!
//! The listener uses rmcp's Streamable HTTP server transport (one `/mcp`
//! endpoint, session POST/GET/DELETE). Every request to that path needs
//! `Authorization: Bearer <token>`. The token is a password: a caller who
//! has it can open SSH sessions and run commands.
//!
//! Plain HTTP is accepted only when the bind address is loopback. Any other
//! address refuses to start unless `--tls-cert` and `--tls-key` are both set.
//! The process does not mint a certificate.

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::http_guard::{
    constant_time_eq, host_allowed_with_default_port, origin_allowed_for_scheme,
};
use crate::server::SshConnectServer;

const ENDPOINT_PATH: &str = "/mcp";

pub struct McpHttpOptions {
    pub port: u16,
    /// Local address to bind. Default is loopback. `0.0.0.0` / `::` listen on
    /// every interface and require TLS.
    pub bind: IpAddr,
    /// `--token`. `None` means read `SSHCONNECT_MCP_TOKEN`, then generate one.
    pub token: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// `--broker`. Default is isolated HTTP sessions with no stdio broker.
    pub broker: bool,
}

impl Default for McpHttpOptions {
    fn default() -> Self {
        Self {
            port: 8080,
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            token: None,
            tls_cert: None,
            tls_key: None,
            broker: false,
        }
    }
}

/// How Streamable HTTP sessions obtain an [`SshConnectServer`].
#[derive(Clone)]
pub enum HttpSessions {
    /// Each HTTP MCP session gets its own pool and session registry.
    Isolated,
    /// Legacy shared state, used only with `--broker`.
    Shared(SshConnectServer),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenSource {
    /// `--token`. Visible in the process list.
    Flag,
    /// `SSHCONNECT_MCP_TOKEN`.
    Env,
    /// Printed once to stderr.
    Generated,
}

#[derive(Debug)]
pub enum TransportSecurity {
    PlainHttp,
    Tls { cert: PathBuf, key: PathBuf },
}

pub struct Prepared {
    pub bind: IpAddr,
    pub port: u16,
    pub token: String,
    pub token_source: TokenSource,
    pub security: TransportSecurity,
}

/// Decide whether this bind address may speak plaintext HTTP.
///
/// Loopback (`127.0.0.0/8` and `::1`) never leaves the machine, so plaintext
/// is allowed. `0.0.0.0`, `::`, and every other address must use TLS.
pub fn transport_security(
    bind: IpAddr,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> anyhow::Result<TransportSecurity> {
    match (cert, key) {
        (None, None) if bind.is_loopback() => Ok(TransportSecurity::PlainHttp),
        (None, None) => anyhow::bail!(
            "refusing to listen on {bind} without TLS. Pass --tls-cert and --tls-key. \
             Plain HTTP is only allowed for a loopback address (127.0.0.1, ::1, \
             and other addresses in 127.0.0.0/8)."
        ),
        (Some(cert), Some(key)) => Ok(TransportSecurity::Tls {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
        }),
        (Some(_), None) => anyhow::bail!("--tls-cert requires --tls-key"),
        (None, Some(_)) => anyhow::bail!("--tls-key requires --tls-cert"),
    }
}

pub fn resolve_token(
    flag: Option<String>,
    env: Option<&str>,
) -> anyhow::Result<(String, TokenSource)> {
    let (raw, source) = if let Some(flag) = flag {
        (flag, TokenSource::Flag)
    } else if let Some(env) = env.map(str::trim).filter(|s| !s.is_empty()) {
        (env.to_string(), TokenSource::Env)
    } else {
        (
            uuid::Uuid::new_v4().simple().to_string(),
            TokenSource::Generated,
        )
    };
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!(
            "MCP token must be one non-empty word with no spaces. \
             Set SSHCONNECT_MCP_TOKEN or pass --token."
        );
    }
    Ok((raw, source))
}

pub fn prepare(opts: McpHttpOptions) -> anyhow::Result<Prepared> {
    let env = std::env::var("SSHCONNECT_MCP_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    prepare_with_env(opts, env.as_deref())
}

pub fn prepare_with_env(opts: McpHttpOptions, env: Option<&str>) -> anyhow::Result<Prepared> {
    let security =
        transport_security(opts.bind, opts.tls_cert.as_deref(), opts.tls_key.as_deref())?;
    let (token, token_source) = resolve_token(opts.token, env)?;
    Ok(Prepared {
        bind: opts.bind,
        port: opts.port,
        token,
        token_source,
        security,
    })
}

/// `Authorization` matches the run's bearer token.
/// The scheme is case-insensitive. The token is compared in constant time.
pub fn bearer_authorized(header: Option<&str>, token: &str) -> bool {
    let Some(header) = header else {
        return false;
    };
    let Some((scheme, rest)) = header.trim().split_once(|c: char| c.is_whitespace()) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let presented = rest.trim();
    if presented.is_empty() || presented.chars().any(char::is_whitespace) {
        return false;
    }
    constant_time_eq(presented.as_bytes(), token.as_bytes())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    Allow,
    NotFound,
    Forbidden,
    Unauthorized,
}

/// Host, Origin, and bearer checks for one request.
///
/// `Host` follows the saved-hosts UI: DNS names are rejected, IP literals
/// must match the bind address (any IP literal when the bind is wildcard).
/// A missing `Origin` is allowed — MCP clients are not browsers. A present
/// `Origin` must use this listener's scheme and an allowed host.
pub fn gate_request(
    path: &str,
    host: Option<&str>,
    origin: Option<&str>,
    authorization: Option<&str>,
    bind: IpAddr,
    port: u16,
    tls: bool,
    token: &str,
) -> Gate {
    if path != ENDPOINT_PATH {
        return Gate::NotFound;
    }
    let default_port = if tls { 443 } else { 80 };
    let host_ok = host.is_some_and(|h| host_allowed_with_default_port(h, bind, port, default_port));
    if !host_ok {
        return Gate::Forbidden;
    }
    if let Some(origin) = origin {
        let scheme = if tls { "https" } else { "http" };
        if !origin_allowed_for_scheme(origin, bind, port, scheme, default_port) {
            return Gate::Forbidden;
        }
    }
    if !bearer_authorized(authorization, token) {
        return Gate::Unauthorized;
    }
    Gate::Allow
}

/// Listen and serve until `cancel` fires (Ctrl+C in [`run`]).
pub async fn run(opts: McpHttpOptions) -> anyhow::Result<()> {
    let broker = opts.broker;
    let prepared = prepare(opts)?;
    let tls = load_tls(&prepared.security)?;
    let listen = SocketAddr::new(prepared.bind, prepared.port);
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {listen}: {e}"))?;
    let sessions = if broker {
        HttpSessions::Shared(SshConnectServer::bootstrap().await)
    } else {
        HttpSessions::Isolated
    };
    let shutdown = match &sessions {
        HttpSessions::Shared(server) => Some(server.clone()),
        HttpSessions::Isolated => None,
    };
    let cancel = CancellationToken::new();
    let ctrl_c = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        ctrl_c.cancel();
    });
    let result = serve_on(listener, prepared, sessions, tls, cancel).await;
    if let Some(server) = shutdown {
        server.shutdown_broker();
    }
    result
}

pub async fn serve_on(
    listener: TcpListener,
    prepared: Prepared,
    sessions: HttpSessions,
    tls: Option<Arc<rustls::ServerConfig>>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let addr = listener
        .local_addr()
        .map_err(|e| anyhow::anyhow!("no TCP listen address: {e}"))?;
    print_banner(&prepared, addr);

    let mcp = mcp_service(sessions, prepared.bind, cancel.clone());
    let guarded = Guarded {
        inner: mcp,
        bind: prepared.bind,
        port: addr.port(),
        tls: matches!(prepared.security, TransportSecurity::Tls { .. }),
        token: Arc::from(prepared.token.as_str()),
    };
    let acceptor = tls.map(TlsAcceptor::from);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) if cancel.is_cancelled() => break,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                };
                let guarded = guarded.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    drive_connection(tcp, acceptor, guarded).await;
                });
            }
        }
    }
    Ok(())
}

fn mcp_service(
    sessions: HttpSessions,
    bind: IpAddr,
    cancel: CancellationToken,
) -> StreamableHttpService<SshConnectServer, LocalSessionManager> {
    // rmcp calls the factory once per HTTP MCP session. Isolated mode gives
    // each session its own ConnectionPool and SessionManager, so two clients
    // can `connect` the same session name without SessionExists collisions.
    // Shared mode is the opt-in `--broker` path.
    let mut config = StreamableHttpServerConfig::default().with_cancellation_token(cancel);
    let hosts = rmcp_allowed_hosts(bind);
    if hosts.is_empty() {
        // Wildcard bind. rmcp's list cannot say "any IP literal, no DNS names".
        // `gate_request` enforces that policy before the request gets here.
        config = config.disable_allowed_hosts();
    } else {
        config = config.with_allowed_hosts(hosts);
    }
    match sessions {
        HttpSessions::Isolated => StreamableHttpService::new(
            || Ok(SshConnectServer::standalone()),
            Arc::new(LocalSessionManager::default()),
            config,
        ),
        HttpSessions::Shared(server) => StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(LocalSessionManager::default()),
            config,
        ),
    }
}

/// Hosts rmcp itself will accept. Empty means "disable rmcp's list" — only
/// used for a wildcard bind, where our own gate is the DNS-rebinding check.
fn rmcp_allowed_hosts(bind: IpAddr) -> Vec<String> {
    if bind.is_unspecified() {
        return Vec::new();
    }
    let mut hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let rendered = bind.to_string();
    if !hosts.iter().any(|h| h == &rendered) {
        hosts.push(rendered);
    }
    hosts
}

fn load_tls(security: &TransportSecurity) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    let TransportSecurity::Tls { cert, key } = security else {
        return Ok(None);
    };
    warn_key_mode(key);
    let cert_pem = std::fs::read(cert)
        .map_err(|e| anyhow::anyhow!("cannot read TLS certificate {}: {e}", cert.display()))?;
    let key_pem = std::fs::read(key)
        .map_err(|e| anyhow::anyhow!("cannot read TLS private key {}: {e}", key.display()))?;
    let mut cert_reader = std::io::Cursor::new(cert_pem);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("invalid TLS certificate PEM in {}: {e}", cert.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "TLS certificate file {} contains no CERTIFICATE block",
            cert.display()
        );
    }
    let mut key_reader = std::io::Cursor::new(key_pem);
    let key_der = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| anyhow::anyhow!("invalid TLS private key PEM in {}: {e}", key.display()))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "TLS private key file {} contains no key. Use an unencrypted PEM (PKCS#8 or PKCS#1).",
                key.display()
            )
        })?;
    // `private_key` stops at the first key. Reject a second key instead of
    // ignoring it.
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut key_reader, &mut rest);
    if rest.contains("PRIVATE KEY") {
        anyhow::bail!(
            "TLS private key file {} contains more than one key",
            key.display()
        );
    }
    // ring, not aws-lc: this binary already avoids the aws-lc C toolchain.
    // rustls deprecates that provider because it has no post-quantum exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("TLS provider does not support a safe protocol version: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|e| anyhow::anyhow!("cannot use TLS certificate and key: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(config)))
}

fn warn_key_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o077;
            if mode != 0 {
                eprintln!(
                    "  Внимание: ключ {} доступен не только владельцу (лишние права {:o}).",
                    path.display(),
                    meta.permissions().mode() & 0o777
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn print_banner(prepared: &Prepared, addr: SocketAddr) {
    let tls = matches!(prepared.security, TransportSecurity::Tls { .. });
    let scheme = if tls { "https" } else { "http" };
    let host = display_host(prepared.bind);
    let port = addr.port();
    eprintln!();
    eprintln!("  SSH-Connect — MCP по Streamable HTTP");
    eprintln!("  Слушает: {addr}");
    eprintln!("  Эндпоинт: {scheme}://{host}:{port}{ENDPOINT_PATH}");
    match prepared.token_source {
        TokenSource::Generated => {
            eprintln!("  Токен (печатается один раз): {}", prepared.token);
            eprintln!("  Заголовок: Authorization: Bearer {}", prepared.token);
        }
        TokenSource::Env => {
            eprintln!("  Авторизация: Bearer-токен из SSHCONNECT_MCP_TOKEN");
        }
        TokenSource::Flag => {
            eprintln!("  Авторизация: Bearer-токен из --token");
            eprintln!("  --token виден в списке процессов. Надёжнее задать SSHCONNECT_MCP_TOKEN.");
        }
    }
    if prepared.token.chars().count() < 16 {
        eprintln!("  Внимание: токен короче 16 символов. Для сети нужен длинный случайный секрет.");
    }
    match &prepared.security {
        TransportSecurity::Tls { cert, key } => {
            eprintln!("  TLS-сертификат: {}", cert.display());
            eprintln!("  TLS-ключ: {}", key.display());
        }
        TransportSecurity::PlainHttp => {
            eprintln!("  TLS нет: обычный HTTP разрешён только на loopback.");
        }
    }
    if !prepared.bind.is_loopback() {
        eprintln!("  Внимание: MCP доступен не только с этого компьютера.");
        eprintln!("  Токен — пароль. С ним открываются SSH-сессии и выполняются команды,");
        eprintln!("  в том числе с сохранёнными паролями хостов. Не публикуйте порт.");
        eprintln!("  В URL указывайте IP-адрес, не DNS-имя: проверка Host отклоняет имена.");
        if prepared.bind.is_unspecified() {
            eprintln!("  Для другого компьютера подставьте IP этой машины вместо {host}.");
        }
    }
    eprintln!("  Остановить: Ctrl+C.");
    eprintln!();
}

fn display_host(bind: IpAddr) -> String {
    match bind {
        IpAddr::V4(v4) if v4.is_unspecified() || v4.is_loopback() => "127.0.0.1".to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() || v6.is_loopback() => "[::1]".to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
        other => other.to_string(),
    }
}

type HttpResponse = Response<BoxBody<Bytes, Infallible>>;

#[derive(Clone)]
struct Guarded<S> {
    inner: S,
    bind: IpAddr,
    port: u16,
    tls: bool,
    token: Arc<str>,
}

impl<S> tower::Service<Request<Incoming>> for Guarded<S>
where
    S: tower::Service<Request<Incoming>, Response = HttpResponse, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    type Response = HttpResponse;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { Ok(this.dispatch(req).await) })
    }
}

impl<S> Guarded<S>
where
    S: tower::Service<Request<Incoming>, Response = HttpResponse, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    async fn dispatch(self, req: Request<Incoming>) -> HttpResponse {
        let path = req.uri().path().to_string();
        let host = header_str(req.headers(), http::header::HOST);
        let origin = header_str(req.headers(), http::header::ORIGIN);
        let authorization = header_str(req.headers(), http::header::AUTHORIZATION);
        let decision = gate_request(
            &path,
            host.as_deref(),
            origin.as_deref(),
            authorization.as_deref(),
            self.bind,
            self.port,
            self.tls,
            &self.token,
        );
        if decision != Gate::Allow {
            // Dropping an unread body makes hyper abort the connection before
            // the status line is flushed. Read it, then reject.
            let _ = req.into_body().collect().await;
            return match decision {
                Gate::NotFound => text(StatusCode::NOT_FOUND, "not found"),
                Gate::Forbidden => text(StatusCode::FORBIDDEN, "forbidden"),
                Gate::Unauthorized => unauthorized(),
                Gate::Allow => unreachable!("rejected requests are not Allow"),
            };
        }
        match self.inner.oneshot(req).await {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }
}

fn header_str(headers: &http::HeaderMap, name: http::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn text(status: StatusCode, body: &'static str) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("valid response")
}

fn unauthorized() -> HttpResponse {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            http::header::WWW_AUTHENTICATE,
            "Bearer realm=\"ssh-connect\"",
        )
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .header(http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from("unauthorized")).boxed())
        .expect("valid response")
}

async fn drive_connection<S>(tcp: TcpStream, acceptor: Option<TlsAcceptor>, guarded: S)
where
    S: tower::Service<Request<Incoming>, Response = HttpResponse, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let _ = tcp.set_nodelay(true);
    let result = async {
        if let Some(acceptor) = acceptor {
            let tls = acceptor.accept(tcp).await?;
            serve_http(tls, guarded).await?;
        } else {
            serve_http(tcp, guarded).await?;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    }
    .await;
    if let Err(e) = result {
        tracing::debug!(error = %e, "HTTP connection closed");
    }
}

async fn serve_http<I, S>(io: I, service: S) -> Result<(), hyper::Error>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: tower::Service<Request<Incoming>, Response = HttpResponse, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    let io = TokioIo::new(io);
    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
        let service = service.clone();
        async move { service.oneshot(req).await }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(io, svc)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn opts_bind(bind: IpAddr) -> McpHttpOptions {
        McpHttpOptions {
            bind,
            ..McpHttpOptions::default()
        }
    }

    #[test]
    fn non_loopback_without_tls_is_refused() {
        for bind in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "192.168.1.10".parse().unwrap(),
        ] {
            let err = transport_security(bind, None, None).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("without TLS"), "{msg}");
            assert!(msg.contains("--tls-cert"), "{msg}");
            assert!(msg.contains(&bind.to_string()), "{msg}");
        }
    }

    #[test]
    fn loopback_without_tls_is_plain_http() {
        for bind in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            assert!(matches!(
                transport_security(bind, None, None).unwrap(),
                TransportSecurity::PlainHttp
            ));
        }
    }

    #[test]
    fn cert_and_key_must_be_paired() {
        let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let cert = Path::new("cert.pem");
        let key = Path::new("key.pem");
        assert!(transport_security(bind, Some(cert), None).is_err());
        assert!(transport_security(bind, None, Some(key)).is_err());
        let wide = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert!(matches!(
            transport_security(wide, Some(cert), Some(key)).unwrap(),
            TransportSecurity::Tls { .. }
        ));
    }

    #[test]
    fn token_flag_beats_env_and_blank_env_is_generated() {
        let (token, source) =
            resolve_token(Some("from-flag-value".into()), Some("from-env")).unwrap();
        assert_eq!(token, "from-flag-value");
        assert_eq!(source, TokenSource::Flag);

        let (token, source) = resolve_token(None, Some("  from-env  ")).unwrap();
        assert_eq!(token, "from-env");
        assert_eq!(source, TokenSource::Env);

        let (token, source) = resolve_token(None, Some("   ")).unwrap();
        assert_eq!(source, TokenSource::Generated);
        assert_eq!(token.len(), 32);

        assert!(resolve_token(Some("has space".into()), None).is_err());
        assert!(resolve_token(None, Some("also bad")).is_err());
    }

    #[test]
    fn bearer_rejects_missing_wrong_and_non_bearer_schemes() {
        let token = "test-token-0123456789";
        assert!(!bearer_authorized(None, token));
        assert!(!bearer_authorized(Some(""), token));
        assert!(!bearer_authorized(Some("Bearer wrong-token-value"), token));
        assert!(!bearer_authorized(
            Some("Basic test-token-0123456789"),
            token
        ));
        assert!(!bearer_authorized(Some("test-token-0123456789"), token));
        assert!(!bearer_authorized(
            Some("Bearer test-token-0123456789 extra"),
            token
        ));
        assert!(bearer_authorized(
            Some("Bearer test-token-0123456789"),
            token
        ));
        assert!(bearer_authorized(
            Some("bearer test-token-0123456789"),
            token
        ));
    }

    #[test]
    fn gate_rejects_unauthenticated_and_dns_hosts() {
        let token = "test-token-0123456789";
        let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let auth = Some("Bearer test-token-0123456789");
        assert_eq!(
            gate_request(
                "/mcp",
                Some("127.0.0.1:8080"),
                None,
                None,
                bind,
                8080,
                false,
                token
            ),
            Gate::Unauthorized
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("127.0.0.1:8080"),
                None,
                Some("Bearer nope-not-the-token"),
                bind,
                8080,
                false,
                token
            ),
            Gate::Unauthorized
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("evil.example:8080"),
                None,
                auth,
                bind,
                8080,
                false,
                token
            ),
            Gate::Forbidden
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("127.0.0.1:8080"),
                Some("http://evil.example:8080"),
                auth,
                bind,
                8080,
                false,
                token
            ),
            Gate::Forbidden
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("127.0.0.1:8080"),
                None,
                auth,
                bind,
                8080,
                false,
                token
            ),
            Gate::Allow
        );
        assert_eq!(
            gate_request(
                "/",
                Some("127.0.0.1:8080"),
                None,
                None,
                bind,
                8080,
                false,
                token
            ),
            Gate::NotFound
        );
    }

    #[test]
    fn wildcard_bind_allows_ip_literals_and_https_origin() {
        let token = "test-token-0123456789";
        let bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let auth = Some("Bearer test-token-0123456789");
        assert_eq!(
            gate_request(
                "/mcp",
                Some("10.1.2.3:8443"),
                None,
                auth,
                bind,
                8443,
                true,
                token
            ),
            Gate::Allow
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("evil.example:8443"),
                None,
                auth,
                bind,
                8443,
                true,
                token
            ),
            Gate::Forbidden
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("10.1.2.3:8443"),
                Some("http://10.1.2.3:8443"),
                auth,
                bind,
                8443,
                true,
                token
            ),
            Gate::Forbidden
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("10.1.2.3:8443"),
                Some("https://10.1.2.3:8443"),
                auth,
                bind,
                8443,
                true,
                token
            ),
            Gate::Allow
        );
        // Omitted port means 443 only when this listener is actually on 443.
        assert_eq!(
            gate_request("/mcp", Some("10.1.2.3"), None, auth, bind, 443, true, token),
            Gate::Allow
        );
        assert_eq!(
            gate_request(
                "/mcp",
                Some("10.1.2.3"),
                None,
                auth,
                bind,
                8443,
                true,
                token
            ),
            Gate::Forbidden
        );
    }

    #[tokio::test]
    async fn streamable_http_rejects_bad_auth_and_serves_initialize() {
        let token = "test-token-0123456789";
        let prepared = prepare_with_env(
            McpHttpOptions {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
                token: Some(token.to_string()),
                tls_cert: None,
                tls_key: None,
                broker: false,
            },
            None,
        )
        .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let cancel_serve = cancel.clone();
        let serve = tokio::spawn(async move {
            serve_on(
                listener,
                prepared,
                HttpSessions::Isolated,
                None,
                cancel_serve,
            )
            .await
        });

        let missing = exchange(
            addr,
            &request(addr, "POST", "/mcp", None, "{\"jsonrpc\":\"2.0\"}"),
        )
        .await;
        assert_eq!(status_of(&missing), Some(401), "{missing}");
        assert!(missing.to_ascii_lowercase().contains("www-authenticate"));
        assert!(missing.contains("unauthorized"));
        assert!(
            !missing.contains("\"serverInfo\""),
            "unauthenticated request must not reach MCP: {missing}"
        );

        let wrong = exchange(
            addr,
            &request(
                addr,
                "POST",
                "/mcp",
                Some("Bearer definitely-not-the-token"),
                "{}",
            ),
        )
        .await;
        assert_eq!(status_of(&wrong), Some(401), "{wrong}");

        let dns = exchange(
            addr,
            &request_with_host(
                &format!("evil.example:{}", addr.port()),
                "POST",
                "/mcp",
                Some(&format!("Bearer {token}")),
                "{}",
            ),
        )
        .await;
        assert_eq!(status_of(&dns), Some(403), "{dns}");

        let other = exchange(
            addr,
            &request(addr, "GET", "/", Some(&format!("Bearer {token}")), ""),
        )
        .await;
        assert_eq!(status_of(&other), Some(404), "{other}");

        let init = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "ssh-connect-test", "version": "0.0.0"}
            }
        })
        .to_string();
        let ok = exchange(
            addr,
            &request(
                addr,
                "POST",
                "/mcp",
                Some(&format!("Bearer {token}")),
                &init,
            ),
        )
        .await;
        assert_eq!(status_of(&ok), Some(200), "{ok}");
        assert!(
            ok.contains("ssh-connect"),
            "initialize did not name this server:\n{ok}"
        );

        cancel.cancel();
        serve.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn concurrent_http_sessions_are_isolated_and_call_tools() {
        let token = "test-token-0123456789";
        let prepared = prepare_with_env(
            McpHttpOptions {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
                token: Some(token.to_string()),
                tls_cert: None,
                tls_key: None,
                broker: false,
            },
            None,
        )
        .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let cancel_serve = cancel.clone();
        let serve = tokio::spawn(async move {
            serve_on(
                listener,
                prepared,
                HttpSessions::Isolated,
                None,
                cancel_serve,
            )
            .await
        });

        let (telnet_port, telnet_cancel) = spawn_hold_tcp().await;
        let auth = format!("Bearer {token}");

        let session_a = init_http_session(addr, &auth, "client-a").await;
        let session_b = init_http_session(addr, &auth, "client-b").await;
        assert_ne!(
            session_a, session_b,
            "each client must get its own HTTP session"
        );

        let connect_body = |id: u64| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "connect",
                    "arguments": {
                        "name": "sw1",
                        "protocol": "telnet",
                        "host": "127.0.0.1",
                        "port": telnet_port
                    }
                }
            })
            .to_string()
        };

        let connect_a_body = connect_body(2);
        let connect_b_body = connect_body(2);
        let (connect_a, connect_b) = tokio::join!(
            http_rpc(addr, &auth, Some(&session_a), &connect_a_body),
            http_rpc(addr, &auth, Some(&session_b), &connect_b_body),
        );
        assert!(
            connect_a.contains("connected") && connect_a.contains("sw1"),
            "session A connect failed:\n{connect_a}"
        );
        assert!(
            connect_b.contains("connected") && connect_b.contains("sw1"),
            "session B connect failed:\n{connect_b}"
        );
        assert!(
            !connect_a.to_ascii_lowercase().contains("already open")
                && !connect_b.to_ascii_lowercase().contains("already open"),
            "independent HTTP sessions must not collide on SessionExists:\nA:{connect_a}\nB:{connect_b}"
        );

        let list_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_sessions", "arguments": {} }
        })
        .to_string();
        let (list_a, list_b) = tokio::join!(
            http_rpc(addr, &auth, Some(&session_a), &list_body),
            http_rpc(addr, &auth, Some(&session_b), &list_body),
        );
        assert!(
            list_a.contains("sw1"),
            "session A lost its session:\n{list_a}"
        );
        assert!(
            list_b.contains("sw1"),
            "session B lost its session:\n{list_b}"
        );

        let disconnect = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "disconnect", "arguments": { "session": "sw1" } }
        })
        .to_string();
        let disconnected = http_rpc(addr, &auth, Some(&session_a), &disconnect).await;
        assert!(
            disconnected.contains("disconnected"),
            "session A disconnect failed:\n{disconnected}"
        );

        let list_a = http_rpc(addr, &auth, Some(&session_a), &list_body).await;
        let list_b = http_rpc(addr, &auth, Some(&session_b), &list_body).await;
        assert!(
            !list_a.contains("sw1"),
            "session A should be empty after its own disconnect:\n{list_a}"
        );
        assert!(
            list_b.contains("sw1"),
            "disconnect in session A must not close session B:\n{list_b}"
        );

        telnet_cancel.cancel();
        cancel.cancel();
        serve.await.unwrap().unwrap();
    }

    async fn spawn_hold_tcp() -> (u16, CancellationToken) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    accepted = listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            tokio::spawn(async move {
                                let _hold = stream;
                                std::future::pending::<()>().await;
                            });
                        }
                    }
                }
            }
        });
        (port, cancel)
    }

    async fn init_http_session(addr: SocketAddr, auth: &str, client_name: &str) -> String {
        let init = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": "0.0.0"}
            }
        })
        .to_string();
        let response = exchange_full(
            addr,
            &request_with_session(addr, "POST", "/mcp", Some(auth), None, &init),
        )
        .await;
        assert_eq!(status_of(&response), Some(200), "{response}");
        assert!(
            response.contains("ssh-connect"),
            "initialize did not name this server:\n{response}"
        );
        let session = header_value(&response, "mcp-session-id")
            .unwrap_or_else(|| panic!("initialize did not return mcp-session-id:\n{response}"));
        let initialized = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string();
        let note = exchange_full(
            addr,
            &request_with_session(
                addr,
                "POST",
                "/mcp",
                Some(auth),
                Some(&session),
                &initialized,
            ),
        )
        .await;
        let code = status_of(&note);
        assert!(
            matches!(code, Some(200) | Some(202)),
            "initialized notification failed ({code:?}):\n{note}"
        );
        session
    }

    async fn http_rpc(addr: SocketAddr, auth: &str, session: Option<&str>, body: &str) -> String {
        exchange_full(
            addr,
            &request_with_session(addr, "POST", "/mcp", Some(auth), session, body),
        )
        .await
    }

    fn header_value(resp: &str, name: &str) -> Option<String> {
        for line in resp.lines() {
            if line.is_empty() {
                break;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if key.eq_ignore_ascii_case(name) {
                return Some(value.trim().to_string());
            }
        }
        None
    }

    fn request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
    ) -> String {
        request_with_host(&addr.to_string(), method, path, auth, body)
    }

    fn request_with_host(
        host: &str,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
    ) -> String {
        request_with_host_and_session(host, method, path, auth, None, body)
    }

    fn request_with_session(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        session: Option<&str>,
        body: &str,
    ) -> String {
        request_with_host_and_session(&addr.to_string(), method, path, auth, session, body)
    }

    fn request_with_host_and_session(
        host: &str,
        method: &str,
        path: &str,
        auth: Option<&str>,
        session: Option<&str>,
        body: &str,
    ) -> String {
        let mut headers = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n",
            body.len()
        );
        if let Some(auth) = auth {
            headers.push_str("Authorization: ");
            headers.push_str(auth);
            headers.push_str("\r\n");
        }
        if let Some(session) = session {
            headers.push_str("Mcp-Session-Id: ");
            headers.push_str(session);
            headers.push_str("\r\n");
        }
        headers.push_str("\r\n");
        headers.push_str(body);
        headers
    }

    async fn exchange_full(addr: SocketAddr, req: &str) -> String {
        let mut last = String::new();
        for _ in 0..40 {
            match TcpStream::connect(addr).await {
                Ok(mut stream) => {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    stream.write_all(req.as_bytes()).await.unwrap();
                    let mut buf = Vec::new();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(8), async {
                        let mut tmp = [0u8; 4096];
                        loop {
                            match stream.read(&mut tmp).await {
                                Ok(0) => break,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                Err(_) => break,
                            }
                            if buf.len() > 256 * 1024 {
                                break;
                            }
                        }
                    })
                    .await;
                    return String::from_utf8_lossy(&buf).into_owned();
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
        panic!("connect {addr} failed: {last}");
    }

    async fn exchange(addr: SocketAddr, req: &str) -> String {
        let mut last = String::new();
        for _ in 0..40 {
            match TcpStream::connect(addr).await {
                Ok(mut stream) => {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    stream.write_all(req.as_bytes()).await.unwrap();
                    let mut buf = Vec::new();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        let mut tmp = [0u8; 2048];
                        loop {
                            match stream.read(&mut tmp).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if buf
                                        .windows(b"ssh-connect".len())
                                        .any(|w| w == b"ssh-connect")
                                    {
                                        break;
                                    }
                                    if let Some(code) = status_of_bytes(&buf) {
                                        if code != 200 && headers_done(&buf) {
                                            break;
                                        }
                                    }
                                    if buf.len() > 64 * 1024 {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .await;
                    return String::from_utf8_lossy(&buf).into_owned();
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
        panic!("connect {addr} failed: {last}");
    }

    fn status_of(resp: &str) -> Option<u16> {
        status_of_bytes(resp.as_bytes())
    }

    fn status_of_bytes(resp: &[u8]) -> Option<u16> {
        let line = resp.split(|&b| b == b'\n').next()?;
        let line = std::str::from_utf8(line).ok()?;
        line.split_whitespace().nth(1)?.parse().ok()
    }

    fn headers_done(buf: &[u8]) -> bool {
        buf.windows(4).any(|w| w == b"\r\n\r\n")
    }

    #[test]
    fn prepare_refuses_public_bind_before_any_listener() {
        let err = match prepare_with_env(opts_bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), None) {
            Err(e) => e,
            Ok(_) => panic!("public bind without TLS must be refused before listen"),
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("without TLS"), "{msg}");
    }

    #[tokio::test]
    async fn tls_listener_still_rejects_a_missing_token() {
        let dir = std::env::temp_dir().join(format!(
            "ssh-connect-mcp-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate");
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let bind = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let security = transport_security(bind, Some(&cert_path), Some(&key_path)).unwrap();
        let tls = load_tls(&security).unwrap().expect("tls config");

        let prepared = Prepared {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            token: "test-token-0123456789".into(),
            token_source: TokenSource::Env,
            security,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let cancel_serve = cancel.clone();
        let serve = tokio::spawn(async move {
            serve_on(
                listener,
                prepared,
                HttpSessions::Isolated,
                Some(tls),
                cancel_serve,
            )
            .await
        });

        let req = request(addr, "POST", "/mcp", None, "{}");
        let resp = tls_exchange(addr, &req).await;
        assert_eq!(status_of(&resp), Some(401), "{resp}");
        assert!(resp.contains("unauthorized"), "{resp}");

        cancel.cancel();
        serve.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn tls_exchange(addr: SocketAddr, req: &str) -> String {
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug)]
        struct AcceptAny;
        impl ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![
                    rustls::SignatureScheme::RSA_PKCS1_SHA256,
                    rustls::SignatureScheme::RSA_PSS_SHA256,
                    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    rustls::SignatureScheme::ED25519,
                ]
            }
        }

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let mut last = String::new();
        for _ in 0..40 {
            match TcpStream::connect(addr).await {
                Ok(tcp) => {
                    let name = ServerName::try_from("localhost").expect("server name");
                    let mut tls = connector.connect(name, tcp).await.expect("tls handshake");
                    tls.write_all(req.as_bytes()).await.unwrap();
                    let mut buf = Vec::new();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        let mut tmp = [0u8; 2048];
                        loop {
                            match tls.read(&mut tmp).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if status_of_bytes(&buf).is_some() && headers_done(&buf) {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .await;
                    return String::from_utf8_lossy(&buf).into_owned();
                }
                Err(e) => {
                    last = e.to_string();
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
        panic!("tls connect {addr} failed: {last}");
    }
}
