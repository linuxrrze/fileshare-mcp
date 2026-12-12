//! OIDC login (authorization code flow with PKCE).
//!
//! - `GET /auth/login?next=/path` redirects to the identity provider
//! - `GET /auth/callback`         finishes the login, sets the session cookie
//! - `POST /auth/logout`          ends the session
//!
//! Login CSRF: the `state` is bound to the browser by a short-lived cookie
//! and must come back unchanged; the nonce and PKCE verifier stay on the
//! server. The ID token is verified by `openidconnect` (signature, issuer,
//! audience, expiry, nonce). Groups are read from the verified token, or
//! from the userinfo endpoint when the token doesn't carry the claim.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::Engine;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    Shared,
    store::now_secs,
    users::{Policy, User, user_id},
};

/// `OIDC_*` settings.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Requested on top of `openid`.
    pub scopes: Vec<String>,
    /// Claim holding the groups; dots descend into objects
    /// (`realm_access.roles`).
    pub groups_claim: String,
    pub policy: Policy,
    /// PEM file with extra CA certificates (internal identity providers).
    pub ca_file: Option<String>,
}

/// How long a started login may take.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);
/// Started logins kept at once (memory bound against login-start floods).
const MAX_PENDING: usize = 10_000;
/// Provider metadata incl. signing keys is refetched after this long.
const METADATA_TTL: Duration = Duration::from_secs(3600);

struct Pending {
    verifier: String,
    nonce: String,
    next: String,
    started: Instant,
}

pub struct Oidc {
    cfg: OidcConfig,
    redirect: String,
    http: reqwest::Client,
    metadata: tokio::sync::Mutex<Option<(CoreProviderMetadata, Instant)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

/// Cookie names: `__Host-`/`__Secure-` prefixes need https.
pub struct Cookies {
    pub session: &'static str,
    pub login: &'static str,
    pub secure: bool,
}

pub fn cookies(public_url: &str) -> Cookies {
    if public_url.starts_with("https://") {
        Cookies {
            session: "__Host-fs_session",
            login: "__Secure-fs_login",
            secure: true,
        }
    } else {
        Cookies {
            session: "fs_session",
            login: "fs_login",
            secure: false,
        }
    }
}

/// Value of cookie `name` in the request.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn set_cookie(c: &Cookies, name: &str, value: &str, path: &str, max_age: Option<u64>) -> String {
    let mut s = format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax");
    if c.secure {
        s.push_str("; Secure");
    }
    if let Some(a) = max_age {
        s.push_str(&format!("; Max-Age={a}"));
    }
    s
}

/// `next` must be a path on this host: `/x`, never `//host` or `/\host`.
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if n.starts_with('/')
                && !n.starts_with("//")
                && !n.starts_with("/\\")
                && n.len() <= 512
                && !n.chars().any(|c| c.is_control()) =>
        {
            n.to_string()
        }
        _ => "/".into(),
    }
}

/// Groups under `path` (dots descend) in a claims object: an array of
/// strings (numbers are stringified) or a single string.
pub fn extract_groups(claims: &Value, path: &str) -> Option<Vec<String>> {
    let mut v = claims;
    for part in path.split('.') {
        v = v.get(part)?;
    }
    let one = |x: &Value| match x {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    match v {
        Value::Array(a) => Some(a.iter().filter_map(one).collect()),
        other => one(other).map(|g| vec![g]),
    }
}

/// The payload of a compact JWT, without any verification: only for a
/// token that was verified already.
fn jwt_payload(jwt: &str) -> Option<Value> {
    let b = jwt.split('.').nth(1)?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&raw).ok()
}

fn display_name(claims: &Value, sub: &str) -> String {
    ["name", "preferred_username", "email"]
        .iter()
        .find_map(|k| claims.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(sub)
        .chars()
        .take(200)
        .collect()
}

#[derive(Debug)]
pub struct LoginError {
    status: StatusCode,
    msg: String,
}

impl LoginError {
    fn bad(msg: impl Into<String>) -> Self {
        LoginError {
            status: StatusCode::BAD_REQUEST,
            msg: msg.into(),
        }
    }
    fn upstream(what: &str, e: impl std::fmt::Display) -> Self {
        tracing::warn!("oidc {what}: {e}");
        LoginError {
            status: StatusCode::BAD_GATEWAY,
            msg: format!("Login failed: {what} at the identity provider (see the server log)."),
        }
    }
}

impl IntoResponse for LoginError {
    fn into_response(self) -> Response {
        let body = format!(
            "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
             <title>Login</title><body style=\"font:15px system-ui;max-width:640px;margin:40px auto;padding:0 16px\">\
             <p>{}</p><p><a href=\"/\">Back</a></p>",
            crate::serve::esc(&self.msg)
        );
        (self.status, Html(body)).into_response()
    }
}

impl Oidc {
    pub fn new(cfg: OidcConfig, public_url: &str) -> Result<Self, String> {
        let mut b = reqwest::ClientBuilder::new()
            // Following redirects would let the provider steer us (SSRF).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15));
        if let Some(f) = &cfg.ca_file {
            let pem = std::fs::read(f).map_err(|e| format!("OIDC_CA_FILE={f}: {e}"))?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| format!("OIDC_CA_FILE={f}: {e}"))?
            {
                b = b.add_root_certificate(cert);
            }
        }
        IssuerUrl::new(cfg.issuer.clone()).map_err(|e| format!("OIDC_ISSUER: {e}"))?;
        Ok(Oidc {
            redirect: format!("{public_url}/auth/callback"),
            http: b.build().map_err(|e| format!("OIDC http client: {e}"))?,
            cfg,
            metadata: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.cfg.policy
    }

    pub fn issuer(&self) -> &str {
        &self.cfg.issuer
    }

    /// Provider metadata (discovery + signing keys), cached; `force`
    /// refetches (key rotation).
    async fn metadata(&self, force: bool) -> Result<CoreProviderMetadata, LoginError> {
        let mut slot = self.metadata.lock().await;
        if let Some((m, at)) = slot.as_ref()
            && !force
            && at.elapsed() < METADATA_TTL
        {
            return Ok(m.clone());
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.clone())
            .map_err(|e| LoginError::upstream("issuer URL", e))?;
        match CoreProviderMetadata::discover_async(issuer, &self.http).await {
            Ok(m) => {
                *slot = Some((m.clone(), Instant::now()));
                Ok(m)
            }
            // Provider briefly unreachable: keep using what we had.
            Err(e) => match slot.as_ref() {
                Some((m, _)) => {
                    tracing::warn!("oidc discovery failed, using cached metadata: {e}");
                    Ok(m.clone())
                }
                None => Err(LoginError::upstream("discovery", e)),
            },
        }
    }

    fn client(
        &self,
        m: CoreProviderMetadata,
    ) -> Result<
        CoreClient<
            openidconnect::EndpointSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointMaybeSet,
            openidconnect::EndpointMaybeSet,
        >,
        LoginError,
    > {
        let redirect =
            RedirectUrl::new(self.redirect.clone()).map_err(|e| LoginError::bad(e.to_string()))?;
        Ok(CoreClient::from_provider_metadata(
            m,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(redirect))
    }

    /// Start a login: (provider URL to redirect to, state for the cookie).
    pub async fn start(&self, next: String) -> Result<(String, String), LoginError> {
        let client = self.client(self.metadata(false).await?)?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        );
        for s in &self.cfg.scopes {
            req = req.add_scope(Scope::new(s.clone()));
        }
        let (url, state, nonce) = req.set_pkce_challenge(challenge).url();
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.retain(|_, v| v.started.elapsed() < LOGIN_TIMEOUT);
        if p.len() >= MAX_PENDING {
            return Err(LoginError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                msg: "Too many logins in progress, try again in a few minutes.".into(),
            });
        }
        p.insert(
            state.secret().clone(),
            Pending {
                verifier: verifier.secret().clone(),
                nonce: nonce.secret().clone(),
                next,
                started: Instant::now(),
            },
        );
        Ok((url.to_string(), state.secret().clone()))
    }

    /// Finish a login: the verified user (not yet checked against the
    /// policy) and where to go next.
    pub async fn finish(
        &self,
        state: &str,
        cookie_state: Option<&str>,
        code: &str,
    ) -> Result<(User, String), LoginError> {
        // The state must be the one this browser started with.
        if !cookie_state.is_some_and(|c| crate::upload::ct_eq(c, state)) {
            return Err(LoginError::bad(
                "Login failed: the login was started in another browser or tab, or took too long. Please try again.",
            ));
        }
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(state)
            .filter(|p| p.started.elapsed() < LOGIN_TIMEOUT)
            .ok_or_else(|| {
                LoginError::bad("Login failed: unknown or expired login. Please try again.")
            })?;

        let m = self.metadata(false).await?;
        let userinfo_url = m.userinfo_endpoint().map(|u| u.url().clone());
        let client = self.client(m)?;
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| LoginError::upstream("token endpoint", e))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier))
            .request_async(&self.http)
            .await
            .map_err(|e| LoginError::upstream("code exchange", e))?;
        let id_token = token
            .id_token()
            .ok_or_else(|| LoginError::upstream("token response", "no ID token"))?;
        let nonce = Nonce::new(pending.nonce);
        let sub = match id_token.claims(&client.id_token_verifier(), &nonce) {
            Ok(c) => c.subject().as_str().to_string(),
            Err(first) => {
                // Maybe the keys rotated: refetch once and verify again.
                let client = self.client(self.metadata(true).await?)?;
                id_token
                    .claims(&client.id_token_verifier(), &nonce)
                    .map_err(|e| {
                        LoginError::upstream(
                            "ID token verification",
                            format!("{first}; after key refresh: {e}"),
                        )
                    })?
                    .subject()
                    .as_str()
                    .to_string()
            }
        };
        // Verified above: read the remaining claims from the same token.
        let claims = jwt_payload(&id_token.to_string()).unwrap_or(Value::Null);
        let mut groups = extract_groups(&claims, &self.cfg.groups_claim);
        if groups.is_none()
            && let Some(url) = userinfo_url
        {
            groups = self
                .userinfo_groups(url, token.access_token().secret(), &sub)
                .await;
        }
        let groups = groups.unwrap_or_default();
        let user = User {
            uid: user_id(&self.cfg.issuer, &sub),
            name: display_name(&claims, &sub),
            email: claims
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_string),
            sub,
            groups,
            last_login: now_secs(),
        };
        Ok((user, pending.next))
    }

    /// Groups from the userinfo endpoint (JSON responses only); the `sub`
    /// there must match the ID token's.
    async fn userinfo_groups(
        &self,
        url: openidconnect::url::Url,
        access: &str,
        sub: &str,
    ) -> Option<Vec<String>> {
        let r = self
            .http
            .get(url)
            .bearer_auth(access)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .inspect_err(|e| tracing::warn!("oidc userinfo: {e}"))
            .ok()?;
        if !r.status().is_success() {
            tracing::warn!("oidc userinfo: HTTP {}", r.status());
            return None;
        }
        let v: Value = serde_json::from_slice(&r.bytes().await.ok()?).ok()?;
        if v.get("sub").and_then(Value::as_str) != Some(sub) {
            tracing::warn!("oidc userinfo: sub doesn't match the ID token");
            return None;
        }
        extract_groups(&v, &self.cfg.groups_claim)
    }
}

pub fn routes(state: Shared) -> Router {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .with_state(state)
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
}

async fn login(State(st): State<Shared>, Query(q): Query<LoginQuery>) -> Response {
    let Some(oidc) = &st.oidc else {
        return (StatusCode::NOT_FOUND, "login is not configured\n").into_response();
    };
    let (url, state) = match oidc.start(safe_next(q.next.as_deref())).await {
        Ok(x) => x,
        Err(e) => return no_store(e.into_response()),
    };
    let c = cookies(&st.cfg.public_url);
    let mut r = Redirect::to(&url).into_response();
    if let Ok(v) = HeaderValue::from_str(&set_cookie(
        &c,
        c.login,
        &state,
        "/auth/",
        Some(LOGIN_TIMEOUT.as_secs()),
    )) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    no_store(r)
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(
    State(st): State<Shared>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = &st.oidc else {
        return (StatusCode::NOT_FOUND, "login is not configured\n").into_response();
    };
    let c = cookies(&st.cfg.public_url);
    let ttl = st.cfg.session_ttl;
    let users = st.users.clone();
    let res = async {
        if let Some(e) = q.error {
            let d = q.error_description.unwrap_or_default();
            return Err(LoginError::bad(format!("Login was refused: {e} {d}")));
        }
        let (Some(code), Some(state)) = (q.code, q.state) else {
            return Err(LoginError::bad("Login failed: incomplete response."));
        };
        let (user, next) = oidc
            .finish(&state, cookie(&headers, c.login), &code)
            .await?;
        if !oidc.policy().may_login(&user.groups) {
            tracing::info!(uid = %&user.uid[..8], "login refused: not in OIDC_ALLOWED_GROUPS");
            // Record the current groups: the user's access tokens act with
            // them and stop working now. Old sessions end too.
            if users.user(&user.uid).is_some()
                && let Err(e) = users.save_user(&user)
            {
                tracing::error!("cannot update refused user: {e}");
            }
            users.delete_sessions_of(&user.uid);
            return Err(LoginError {
                status: StatusCode::FORBIDDEN,
                msg: format!(
                    "{} is not allowed to use this service (missing group membership).",
                    user.name
                ),
            });
        }
        let users = users.clone();
        let session = tokio::task::spawn_blocking(move || {
            users.save_user(&user)?;
            users.create_session(&user, ttl).map(|s| (s, user))
        })
        .await
        .map_err(|e| LoginError::upstream("session", e))?
        .map_err(|e| {
            tracing::error!("cannot store session: {e}");
            LoginError {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                msg: "Login failed: storage error.".into(),
            }
        })?;
        Ok((session, next))
    }
    .await;
    let mut r = match res {
        Ok(((session, user), next)) => {
            tracing::info!(uid = %&user.uid[..8], groups = user.groups.len(), "login");
            let mut r = Redirect::to(&next).into_response();
            if let Ok(v) = HeaderValue::from_str(&set_cookie(
                &c,
                c.session,
                &session,
                "/",
                Some(ttl.as_secs()),
            )) {
                r.headers_mut().append(header::SET_COOKIE, v);
            }
            r
        }
        Err(e) => e.into_response(),
    };
    // The login cookie has done its job either way.
    if let Ok(v) = HeaderValue::from_str(&set_cookie(&c, c.login, "", "/auth/", Some(0))) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    no_store(r)
}

/// `POST /auth/logout` (the access layer checks the Origin of cookie
/// requests, so another site can't log users out).
async fn logout(State(st): State<Shared>, headers: HeaderMap) -> Response {
    let c = cookies(&st.cfg.public_url);
    if let Some(s) = cookie(&headers, c.session) {
        st.users.delete_session(s);
    }
    let mut r = Redirect::to("/").into_response();
    *r.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(v) = HeaderValue::from_str(&set_cookie(&c, c.session, "", "/", Some(0))) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    no_store(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn groups_claim_paths() {
        let c = json!({"groups": ["a", "b", 7], "realm_access": {"roles": ["admin"]}, "role": "x"});
        assert_eq!(extract_groups(&c, "groups").unwrap(), ["a", "b", "7"]);
        assert_eq!(extract_groups(&c, "realm_access.roles").unwrap(), ["admin"]);
        assert_eq!(extract_groups(&c, "role").unwrap(), ["x"]);
        assert_eq!(extract_groups(&c, "missing"), None);
        assert_eq!(extract_groups(&c, "realm_access.x"), None);
    }

    #[test]
    fn next_is_local() {
        assert_eq!(safe_next(Some("/me?x=1")), "/me?x=1");
        for bad in ["//evil.example", "/\\evil", "https://evil", "me", "/a\nb"] {
            assert_eq!(safe_next(Some(bad)), "/", "{bad}");
        }
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; fs_session=abc; b=2".parse().unwrap());
        assert_eq!(cookie(&h, "fs_session"), Some("abc"));
        assert_eq!(cookie(&h, "fs"), None);
    }
}
