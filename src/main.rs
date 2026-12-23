//! fileshare -- anonymous, expiring file shares behind unguessable URLs,
//! with an MCP endpoint. See README.md.

mod access;
mod filedrop;
#[cfg(test)]
mod http_tests;
mod i18n;
mod mcp;
mod me;
mod oidc;
#[cfg(test)]
mod oidc_tests;
mod serve;
mod store;
mod upload;
mod users;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
    serve::ListenerExt,
};

use store::Store;
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: String,
    /// App origin (upload page, API, MCP), no trailing slash.
    pub public_url: String,
    /// Content origin serving `/s/<token>/...`, no trailing slash.
    pub content_url: String,
    pub public_host: String,
    pub content_host: String,
    pub default_expiry: Duration,
    pub max_expiry: Duration,
    pub max_upload: u64,
    /// Max files per share (all upload paths); a zip may additionally have
    /// up to the same number of directory entries.
    pub max_files: usize,
    /// Abort an upload whose body sends no data for this long.
    pub upload_idle_timeout: Duration,
    /// Longest an upload may take in total (trickling uploads hold a slot).
    pub upload_max_duration: Duration,
    /// Uploads processed at once; more get 503.
    pub max_concurrent_uploads: usize,
    /// Serve shares with `Content-Security-Policy: sandbox` (opaque origin
    /// per page: no shared storage/cookies between shares or with siblings).
    pub content_sandbox: bool,
    pub upload_token: Option<String>,
    pub mcp_api_key: Option<String>,
    pub mcp_allowed_hosts: Vec<String>,
    /// Clients allowed to upload/delete; empty = everyone.
    pub write_nets: Vec<access::Net>,
    /// Peers whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Vec<access::Net>,
    pub mcp_max_read: u64,
    pub mcp_max_body: usize,
    pub sweep_interval: Duration,
    /// How long an upload link stays open after its first upload.
    pub drop_grace: Duration,
    /// OIDC login; None = no user concept (anonymous/token uploads only).
    pub oidc: Option<oidc::OidcConfig>,
    /// Only logged-in users (session or personal access token) may upload.
    pub require_login: bool,
    pub session_ttl: Duration,
    /// Longest lifetime of a personal access token.
    pub pat_max_ttl: Duration,
}

impl Config {
    /// Two hostnames configured: content and app are separate origins.
    pub fn split_hosts(&self) -> bool {
        self.public_host != self.content_host
    }
    /// Content on another host *name*, not only another port: browsers
    /// keep cookies apart by name only, so a page on `app:8443` could set
    /// the app's cookies.
    pub fn split_hostnames(&self) -> bool {
        host_name(&self.public_host) != host_name(&self.content_host)
    }
    pub fn share_url(&self, token: &str) -> String {
        format!("{}/s/{token}/", self.content_url)
    }
    pub fn file_url(&self, token: &str, path: &str) -> String {
        format!(
            "{}/s/{token}/{}",
            self.content_url,
            serve::encode_path(path)
        )
    }

    fn from_env() -> Result<Self, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let dur = |k: &str, d: &str| -> Result<Duration, String> {
            let v = var(k).unwrap_or_else(|| d.into());
            humantime::parse_duration(&v).map_err(|e| format!("{k}={v}: {e}"))
        };
        let num = |k: &str, d: u64| -> Result<u64, String> {
            match var(k) {
                None => Ok(d),
                Some(v) => parse_size(&v).ok_or_else(|| format!("{k}={v}: not a size")),
            }
        };
        let bind: SocketAddr = var("BIND")
            .unwrap_or_else(|| "0.0.0.0:8080".into())
            .parse()
            .map_err(|e| format!("BIND: {e}"))?;
        let public_url = var("PUBLIC_URL")
            .unwrap_or_else(|| format!("http://localhost:{}", bind.port()))
            .trim_end_matches('/')
            .to_string();
        let content_url = var("CONTENT_URL")
            .unwrap_or_else(|| public_url.clone())
            .trim_end_matches('/')
            .to_string();
        let public_host =
            url_authority(&public_url).ok_or("PUBLIC_URL must be http(s)://host[:port]")?;
        let content_host =
            url_authority(&content_url).ok_or("CONTENT_URL must be http(s)://host[:port]")?;
        let max_expiry = dur("MAX_EXPIRY", "30d")?;
        Ok(Config {
            bind,
            data_dir: var("DATA_DIR").unwrap_or_else(|| "/data".into()),
            public_url,
            content_url,
            public_host,
            content_host,
            default_expiry: dur("DEFAULT_EXPIRY", "24h")?.min(max_expiry),
            max_expiry,
            max_upload: num("MAX_UPLOAD_SIZE", 1 << 30)?,
            // MAX_ZIP_ENTRIES: the 0.1.0 name of this setting.
            max_files: match var("MAX_FILES") {
                Some(_) => num("MAX_FILES", 10_000)?,
                None => num("MAX_ZIP_ENTRIES", 10_000)?,
            }
            .max(1) as usize,
            upload_idle_timeout: dur("UPLOAD_IDLE_TIMEOUT", "60s")?,
            upload_max_duration: dur("UPLOAD_MAX_DURATION", "6h")?,
            max_concurrent_uploads: num("MAX_CONCURRENT_UPLOADS", 16)?.max(1) as usize,
            content_sandbox: match var("CONTENT_SANDBOX") {
                None => true,
                Some(v) => upload::parse_bool(&v)
                    .ok_or_else(|| format!("CONTENT_SANDBOX={v}: expected true/false"))?,
            },
            upload_token: secret(var("UPLOAD_TOKEN"), "UPLOAD_TOKEN")?,
            mcp_api_key: secret(var("MCP_API_KEY"), "MCP_API_KEY")?,
            mcp_allowed_hosts: var("MCP_ALLOWED_HOSTS")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            write_nets: access::parse_nets(
                "WRITE_ALLOWED_NETS",
                var("WRITE_ALLOWED_NETS").as_deref(),
            )?,
            trusted_proxies: access::parse_nets(
                "TRUSTED_PROXIES",
                var("TRUSTED_PROXIES").as_deref(),
            )?,
            mcp_max_read: num("MCP_MAX_READ", 5 << 20)?,
            mcp_max_body: num("MCP_MAX_BODY", 8 << 20)? as usize,
            sweep_interval: dur("SWEEP_INTERVAL", "5m")?,
            drop_grace: dur("DROP_GRACE", "30m")?,
            oidc: match var("OIDC_ISSUER") {
                None => None,
                Some(issuer) => {
                    let list = |k: &str| -> Vec<String> {
                        var(k)
                            .map(|v| {
                                v.split([',', ' '])
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    let mut scopes = vec!["profile".to_string(), "email".to_string()];
                    if let Some(extra) = var("OIDC_SCOPES") {
                        scopes = extra
                            .split([',', ' '])
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && *s != "openid")
                            .map(str::to_string)
                            .collect();
                    }
                    Some(oidc::OidcConfig {
                        issuer: issuer.trim_end_matches('/').to_string(),
                        client_id: var("OIDC_CLIENT_ID")
                            .ok_or("OIDC_CLIENT_ID is required with OIDC_ISSUER")?,
                        client_secret: secret(var("OIDC_CLIENT_SECRET"), "OIDC_CLIENT_SECRET")?,
                        scopes,
                        groups_claim: var("OIDC_GROUPS_CLAIM").unwrap_or_else(|| "groups".into()),
                        policy: users::Policy {
                            allowed: list("OIDC_ALLOWED_GROUPS"),
                            upload: list("OIDC_UPLOAD_GROUPS"),
                            admin: list("OIDC_ADMIN_GROUPS"),
                        },
                        ca_file: var("OIDC_CA_FILE"),
                    })
                }
            },
            require_login: match var("REQUIRE_LOGIN") {
                None => false,
                Some(v) => upload::parse_bool(&v)
                    .ok_or_else(|| format!("REQUIRE_LOGIN={v}: expected true/false"))?,
            },
            session_ttl: dur("SESSION_TTL", "12h")?,
            pat_max_ttl: dur("PAT_MAX_EXPIRY", "90d")?,
        })
    }

    /// Settings that are fine one by one but not together.
    fn check(&self) -> Result<(), String> {
        if self.require_login && self.oidc.is_none() {
            return Err("REQUIRE_LOGIN needs OIDC_ISSUER (nobody could log in)".into());
        }
        if self.oidc.is_some() && !self.split_hostnames() && !self.content_sandbox {
            return Err(
                "OIDC login needs CONTENT_URL on a separate hostname (not only another port) \
                 or CONTENT_SANDBOX=true: otherwise uploaded pages can run on the app's \
                 origin or set its cookies"
                    .into(),
            );
        }
        if !self.split_hosts() && !self.content_sandbox && self.mcp_api_key.is_none() {
            return Err(
                "one host for app and content with CONTENT_SANDBOX=false needs MCP_API_KEY: \
                 otherwise uploaded pages run on the app's origin and can use /mcp with \
                 their viewer's network access"
                    .into(),
            );
        }
        if let Some(o) = &self.oidc {
            // Plain http would carry session cookies and access tokens in
            // clear text, and cookies lose the `__Host-` protection.
            if !self.public_url.starts_with("https://") && !loopback_url(&self.public_url) {
                return Err(format!(
                    "OIDC login needs an https PUBLIC_URL (is {}): sessions and \
                     access tokens must not travel in clear text",
                    self.public_url
                ));
            }
            if !o.issuer.starts_with("https://") && !loopback_url(&o.issuer) {
                return Err(format!(
                    "OIDC_ISSUER must be an https URL (is {})",
                    o.issuer
                ));
            }
        }
        Ok(())
    }
}

/// `http://localhost`, `http://127.x.x.x`, `http://[::1]` (with any port):
/// local test setups, where http is fine.
fn loopback_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        // `[addr]` or `[addr]:port`, nothing else after the bracket.
        Some(v6) => match v6.split_once(']') {
            Some((h, rest)) if rest.is_empty() || rest.starts_with(':') => h,
            _ => return false,
        },
        None => authority.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Placeholder value shipped in .env.sample: refuse to start with it, so a
/// copied-but-unedited .env can't run with a publicly known key.
pub const PLACEHOLDER: &str = "CHANGE_ME";
/// Shorter secrets get a startup warning.
const MIN_SECRET_LEN: usize = 16;

fn secret(v: Option<String>, name: &str) -> Result<Option<String>, String> {
    match v {
        Some(v) if v.to_ascii_uppercase().contains(PLACEHOLDER) => Err(format!(
            "{name} is still the .env.sample placeholder -- set a real value \
             (e.g. `openssl rand -hex 32`) or leave it empty to disable"
        )),
        other => Ok(other),
    }
}

/// `uid 1000, gid 1000` of this process (from /proc; no libc dependency).
fn process_ids() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().nth(1)) // effective id
            .unwrap_or("?")
            .to_string()
    };
    format!("uid {}, gid {}", field("Uid:"), field("Gid:"))
}

/// `https://Host.Example:8443/x` -> `host.example:8443`
pub fn url_authority(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let auth = rest.split('/').next()?.to_ascii_lowercase();
    (!auth.is_empty()).then_some(auth)
}

/// `host.example:8443` -> `host.example`, `[::1]:80` -> `[::1]`.
pub fn host_name(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority.split_inclusive(']').next().unwrap_or(authority);
    }
    authority.split(':').next().unwrap_or(authority)
}

/// `1G`, `500M`, `64k`, `1048576` (binary multiples).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        None => (s, 1u64),
        Some((i, _)) => {
            let m = match s[i..]
                .trim()
                .to_ascii_lowercase()
                .trim_end_matches("ib")
                .trim_end_matches('b')
            {
                "" => 1,
                "k" => 1 << 10,
                "m" => 1 << 20,
                "g" => 1 << 30,
                "t" => 1 << 40,
                _ => return None,
            };
            (&s[..i], m)
        }
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub users: users::Users,
    pub oidc: Option<oidc::Oidc>,
    /// One permit per upload being received/processed.
    pub upload_slots: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    pub fn new(cfg: Config, store: Store) -> Result<Shared, String> {
        let oidc = cfg
            .oidc
            .clone()
            .map(|o| oidc::Oidc::new(o, &cfg.public_url))
            .transpose()?;
        Ok(Arc::new(AppState {
            upload_slots: Arc::new(tokio::sync::Semaphore::new(cfg.max_concurrent_uploads)),
            users: users::Users::new(store.users_root()),
            oidc,
            cfg,
            store,
        }))
    }
}

pub type Shared = Arc<AppState>;

fn request_host(headers: &HeaderMap) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Host names the app answers on: the `PUBLIC_URL` host, loopback (local
/// checks, the container's own healthcheck) and `MCP_ALLOWED_HOSTS` (e.g. a
/// compose service name). Ports don't matter here.
fn app_host(cfg: &Config, host: &str) -> bool {
    let name = host_name(host);
    let bare = name.trim_start_matches('[').trim_end_matches(']');
    name == host_name(&cfg.public_host)
        || name == "localhost"
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || cfg
            .mcp_allowed_hosts
            .iter()
            .any(|h| host_name(&h.to_ascii_lowercase()) == name)
}

/// Route by Host: the content host serves only `/s/...`; on the app host
/// `/s/...` redirects to the content host. Single-host mode serves both.
/// Any other Host gets 404 (a stray DNS name or the bare IP is no origin
/// the app should run on).
async fn host_guard(State(st): State<Shared>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/healthz" {
        return next.run(req).await;
    }
    let host = request_host(req.headers());
    let on_content = host == st.cfg.content_host;
    if !on_content && !app_host(&st.cfg, &host) {
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    }
    if !st.cfg.split_hosts() {
        return next.run(req).await;
    }
    let is_share = path.starts_with("/s/");
    match (on_content, is_share) {
        (true, false) => (StatusCode::NOT_FOUND, "not found\n").into_response(),
        (false, true) => {
            let pq = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or(path);
            Redirect::permanent(&format!("{}{pq}", st.cfg.content_url)).into_response()
        }
        _ => next.run(req).await,
    }
}

pub fn app(state: Shared) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .merge(upload::routes(state.clone()))
        .merge(filedrop::routes(state.clone()))
        .merge(oidc::routes(state.clone()))
        .merge(me::routes(state.clone()))
        .merge(serve::routes(state.clone()))
        .merge(mcp::routes(state.clone()))
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .layer(middleware::from_fn_with_state(state.clone(), access::layer))
        // Never let a browser guess a type: error texts echo user input.
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// Startup banner (image name + version), rendered by CI and added to the
/// image by .github/scripts/add-banner.sh. The image is FROM scratch, so there
/// is no shell for the usual wrapper: the Dockerfile opts into the built-in
/// mode (`LABEL de.linux-ng.image-banner=builtin`) and the binary prints the
/// file itself. Absent outside the CI-built image (cargo run, tests).
const BANNER_FILE: &str = "/usr/local/share/image-banner.txt";

fn print_banner() {
    if let Ok(text) = std::fs::read(BANNER_FILE) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&text).and_then(|()| out.flush());
    }
}

/// `fileshare healthcheck`: GET /healthz on the local port (for Docker's
/// HEALTHCHECK -- the image has no curl/wget we want to rely on).
fn healthcheck() -> ! {
    let port = std::env::var("BIND")
        .ok()
        .and_then(|b| b.parse::<SocketAddr>().ok())
        .map(|a| a.port())
        .unwrap_or(8080);
    let ok = (|| -> std::io::Result<bool> {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf)?;
        Ok(std::str::from_utf8(&buf[..n])
            .is_ok_and(|l| l.starts_with("HTTP/1.") && l[8..].trim_start().starts_with("200")))
    })()
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 })
}

#[tokio::main]
async fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("healthcheck") => healthcheck(),
        Some("--version" | "-V") => {
            println!("fileshare {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some(other) => {
            eprintln!("usage: fileshare [healthcheck|--version]  (unknown argument {other:?})");
            std::process::exit(2);
        }
        None => {}
    }

    print_banner();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("LOG_LEVEL")
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        .init();

    let cfg = match Config::from_env().and_then(|c| c.check().map(|()| c)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fileshare: configuration error: {e}");
            std::process::exit(2);
        }
    };
    let store = Store::new(&cfg.data_dir).unwrap_or_else(|e| {
        eprintln!("fileshare: cannot use DATA_DIR {}: {e}", cfg.data_dir);
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            let uid = process_ids();
            eprintln!(
                "fileshare: DATA_DIR must be writable by {uid}; for a bind mount run \
                 e.g. `sudo chown -R 1000:1000 <host dir>` on the host"
            );
        }
        std::process::exit(1);
    });
    if !cfg.split_hosts() {
        tracing::warn!(
            "PUBLIC_URL and CONTENT_URL share one host: uploaded HTML runs on the same origin as the \
             upload page and /mcp{}. Set CONTENT_URL to a separate hostname for public deployments.",
            if cfg.content_sandbox {
                ""
            } else {
                " and, with CONTENT_SANDBOX off, can read the upload token the page keeps in the browser"
            }
        );
    }
    if cfg.upload_token.is_none() {
        tracing::info!("UPLOAD_TOKEN unset: anonymous uploads enabled");
    }
    if cfg.mcp_api_key.is_none() {
        tracing::info!("MCP_API_KEY unset: /mcp is unauthenticated");
    }
    for (name, v) in [
        ("UPLOAD_TOKEN", &cfg.upload_token),
        ("MCP_API_KEY", &cfg.mcp_api_key),
    ] {
        if v.as_ref().is_some_and(|v| v.len() < MIN_SECRET_LEN) {
            tracing::warn!(
                "{name} is shorter than {MIN_SECRET_LEN} characters: easy to guess \
                 (use e.g. `openssl rand -hex 32`)"
            );
        }
    }
    if let Some(o) = &cfg.oidc
        && o.policy.allowed.is_empty()
        && o.policy.upload.is_empty()
    {
        tracing::warn!(
            "OIDC_ALLOWED_GROUPS and OIDC_UPLOAD_GROUPS are empty: everyone {} \
             authenticates may log in and upload from any network",
            o.issuer
        );
    }
    let list = |n: &[access::Net]| {
        n.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if cfg.write_nets.is_empty() {
        tracing::info!("WRITE_ALLOWED_NETS unset: every client may upload and delete");
    } else {
        tracing::info!(
            "uploads/deletes only from {}; other clients are read-only",
            list(&cfg.write_nets)
        );
        if cfg.trusted_proxies.is_empty() {
            tracing::info!(
                "TRUSTED_PROXIES unset: X-Forwarded-For is ignored, the TCP peer is the client \
                 (behind a reverse proxy, set TRUSTED_PROXIES to its address)"
            );
        } else {
            tracing::info!(
                "X-Forwarded-For trusted from {}",
                list(&cfg.trusted_proxies)
            );
        }
    }
    tracing::info!(
        "fileshare {} listening on {} (app {}, content {})",
        env!("CARGO_PKG_VERSION"),
        cfg.bind,
        cfg.public_url,
        cfg.content_url
    );

    if let Some(o) = &cfg.oidc {
        tracing::info!(
            "OIDC login via {} (groups claim {:?}){}",
            o.issuer,
            o.groups_claim,
            if cfg.require_login {
                "; REQUIRE_LOGIN: uploads only for logged-in users"
            } else {
                ""
            }
        );
    }
    let state = AppState::new(cfg, store).unwrap_or_else(|e| {
        eprintln!("fileshare: configuration error: {e}");
        std::process::exit(2);
    });

    // expiry sweeper
    {
        let st = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(st.cfg.sweep_interval);
            loop {
                tick.tick().await;
                let store = st.store.clone();
                let users = st.users.clone();
                if let Ok((n, u)) = tokio::task::spawn_blocking(move || {
                    let n = store.sweep();
                    store.sweep_index();
                    (n, users.sweep())
                })
                .await
                {
                    if n > 0 {
                        tracing::info!("sweep: removed {n} expired share(s)");
                    }
                    if u > 0 {
                        tracing::info!("sweep: removed {u} expired session(s)/token(s)");
                    }
                }
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(state.cfg.bind)
        .await
        .unwrap_or_else(|e| {
            eprintln!("fileshare: bind {}: {e}", state.cfg.bind);
            std::process::exit(1);
        })
        // Without TCP_NODELAY a response whose headers and body go out as
        // separate small writes waits ~40 ms for the client's delayed ACK.
        .tap_io(|tcp| {
            let _ = tcp.set_nodelay(true);
        });
    let app = app(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    })
    .await
    .expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority() {
        assert_eq!(
            url_authority("https://Share.Example.de/").as_deref(),
            Some("share.example.de")
        );
        assert_eq!(url_authority("http://a:8080/x").as_deref(), Some("a:8080"));
        assert_eq!(url_authority("ftp://a"), None);
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1G"), Some(1 << 30));
        assert_eq!(parse_size("500M"), Some(500 << 20));
        assert_eq!(parse_size("64KiB"), Some(64 << 10));
        assert_eq!(parse_size("123"), Some(123));
        assert_eq!(parse_size("12X"), None);
    }

    #[test]
    fn placeholder_secret_rejected() {
        assert!(secret(Some("CHANGE_ME".into()), "MCP_API_KEY").is_err());
        assert!(secret(Some("CHANGE_ME-to-a-random-key".into()), "MCP_API_KEY").is_err());
        assert!(secret(Some("change_me".into()), "MCP_API_KEY").is_err());
        assert_eq!(
            secret(Some("s3cret".into()), "X").unwrap().as_deref(),
            Some("s3cret")
        );
        assert_eq!(secret(None, "X").unwrap(), None);
    }
}
