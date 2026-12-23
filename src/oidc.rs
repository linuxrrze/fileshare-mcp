//! OIDC login (authorization code flow with PKCE).
//!
//! - `GET /auth/login?next=/path` redirects to the identity provider
//! - `GET /auth/callback`         finishes the login, sets the session cookie
//! - `POST /auth/logout`          ends the session
//!
//! Login CSRF: the `state`, PKCE verifier, nonce and return path travel in
//! a short-lived `__Host-` cookie, signed with a per-process key (no server
//! table that a flood of login starts could fill). The `state` in the
//! callback must match the cookie's. The ID token is verified by
//! `openidconnect` (signature, issuer, audience, expiry, nonce). Groups are
//! read from the verified token, or from the userinfo endpoint when the
//! token doesn't carry the claim.

use std::time::{Duration, Instant};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::Engine;
use hmac::{KeyInit, Mac};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Shared,
    i18n::Lang,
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
/// Provider metadata incl. signing keys is refetched after this long.
const METADATA_TTL: Duration = Duration::from_secs(3600);

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// A started login, kept in the browser's login cookie (signed).
#[derive(Serialize, Deserialize)]
struct LoginState {
    /// OAuth `state`.
    s: String,
    /// PKCE verifier.
    v: String,
    /// Nonce.
    n: String,
    /// Where to go after the login.
    x: String,
    /// Started (unix seconds).
    t: u64,
}

pub struct Oidc {
    cfg: OidcConfig,
    redirect: String,
    http: reqwest::Client,
    metadata: tokio::sync::Mutex<Option<(CoreProviderMetadata, Instant)>>,
    /// Signs login cookies; new on every start (a restart only cancels
    /// logins in progress).
    key: [u8; 32],
}

/// Cookie names. On https both carry the `__Host-` prefix: the browser
/// then refuses them from sibling hosts (the content host can't plant a
/// login or session cookie with `Domain=`), and they need `Secure`.
pub struct Cookies {
    pub session: &'static str,
    pub login: &'static str,
    pub secure: bool,
}

pub fn cookies(public_url: &str) -> Cookies {
    if public_url.starts_with("https://") {
        Cookies {
            session: "__Host-fs_session",
            login: "__Host-fs_login",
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

/// A failed login, shown as a small page in English or German.
#[derive(Debug)]
pub struct LoginError {
    status: StatusCode,
    msg: String,
    msg_de: String,
}

impl LoginError {
    fn bad(msg: impl Into<String>, msg_de: impl Into<String>) -> Self {
        LoginError {
            status: StatusCode::BAD_REQUEST,
            msg: msg.into(),
            msg_de: msg_de.into(),
        }
    }
    fn upstream(what: &str, e: impl std::fmt::Display) -> Self {
        tracing::warn!("oidc {what}: {e}");
        LoginError {
            status: StatusCode::BAD_GATEWAY,
            msg: format!("Login failed: {what} at the identity provider (see the server log)."),
            msg_de: format!(
                "Anmeldung fehlgeschlagen: {what} beim Identitätsanbieter (siehe Server-Log)."
            ),
        }
    }

    fn render(self, lang: Lang) -> Response {
        let (title, back) = match lang {
            Lang::En => ("Login", "Back"),
            Lang::De => ("Anmeldung", "Zurück"),
        };
        let msg = lang.pick(&self.msg, &self.msg_de);
        let body = format!(
            "<!doctype html><html lang={code}><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
             <title>{title}</title><body style=\"font:15px system-ui;max-width:640px;margin:40px auto;padding:0 16px\">\
             <p>{msg}</p><p><a href=\"/\">{back}</a></p>",
            code = lang.code(),
            msg = crate::serve::esc(msg),
        );
        (
            self.status,
            [
                (axum::http::header::CACHE_CONTROL, "no-store"),
                (
                    axum::http::header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                ),
                (axum::http::header::VARY, "Accept-Language, Cookie"),
            ],
            Html(body),
        )
            .into_response()
    }
}

impl IntoResponse for LoginError {
    fn into_response(self) -> Response {
        self.render(Lang::En)
    }
}

impl Oidc {
    pub fn new(cfg: OidcConfig, public_url: &str) -> Result<Self, String> {
        let mut b = reqwest::ClientBuilder::new()
            // Following redirects would let the provider steer us (SSRF).
            .redirect(reqwest::redirect::Policy::none())
            // An https issuer can't send us to plain-http endpoints (token,
            // keys, userinfo) through its discovery document.
            .https_only(cfg.issuer.starts_with("https://"))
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
            key: rand::random(),
        })
    }

    fn mac(&self) -> HmacSha256 {
        <HmacSha256 as KeyInit>::new_from_slice(&self.key).expect("any key length")
    }

    /// `base64url(json).base64url(hmac)`: cookie-safe characters only.
    fn seal(&self, st: &LoginState) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let body = b64.encode(serde_json::to_vec(st).unwrap_or_default());
        let mut m = self.mac();
        m.update(body.as_bytes());
        format!("{body}.{}", b64.encode(m.finalize().into_bytes()))
    }

    /// The login state, if the cookie is ours, unaltered and not too old.
    fn open(&self, cookie: &str) -> Option<LoginState> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let (body, tag) = cookie.split_once('.')?;
        let mut m = self.mac();
        m.update(body.as_bytes());
        m.verify_slice(&b64.decode(tag).ok()?).ok()?;
        let st: LoginState = serde_json::from_slice(&b64.decode(body).ok()?).ok()?;
        (now_secs().saturating_sub(st.t) < LOGIN_TIMEOUT.as_secs()).then_some(st)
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
        let redirect = RedirectUrl::new(self.redirect.clone()).map_err(|e| {
            LoginError::bad(
                format!("Login failed: {e}"),
                format!("Anmeldung fehlgeschlagen: {e}"),
            )
        })?;
        Ok(CoreClient::from_provider_metadata(
            m,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(redirect))
    }

    /// Start a login: (provider URL to redirect to, login cookie value).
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
        let cookie = self.seal(&LoginState {
            s: state.secret().clone(),
            v: verifier.secret().clone(),
            n: nonce.secret().clone(),
            x: next,
            t: now_secs(),
        });
        Ok((url.to_string(), cookie))
    }

    /// Finish a login: the verified user (not yet checked against the
    /// policy) and where to go next.
    pub async fn finish(
        &self,
        state: &str,
        login_cookie: Option<&str>,
        code: &str,
    ) -> Result<(User, String), LoginError> {
        // The state must be the one this browser started with.
        let pending = login_cookie
            .and_then(|c| self.open(c))
            .filter(|p| crate::upload::ct_eq(&p.s, state))
            .ok_or_else(|| {
                LoginError::bad(
                    "Login failed: the login was started in another browser or tab, or took too long. Please try again.",
                    "Anmeldung fehlgeschlagen: Die Anmeldung wurde in einem anderen Browser oder Tab begonnen oder hat zu lange gedauert. Bitte versuchen Sie es erneut.",
                )
            })?;

        let m = self.metadata(false).await?;
        let userinfo_url = m.userinfo_endpoint().map(|u| u.url().clone());
        let client = self.client(m)?;
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| LoginError::upstream("token endpoint", e))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.v))
            .request_async(&self.http)
            .await
            .map_err(|e| LoginError::upstream("code exchange", e))?;
        let id_token = token
            .id_token()
            .ok_or_else(|| LoginError::upstream("token response", "no ID token"))?;
        let nonce = Nonce::new(pending.n);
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
                .await?;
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
        // Checked when the login started; the cookie is signed, but check
        // again rather than trust it.
        Ok((user, safe_next(Some(&pending.x))))
    }

    /// Groups from the userinfo endpoint (JSON responses only); the `sub`
    /// there must match the ID token's. `Ok(None)`: the claim isn't there
    /// either. A failed request fails the login: taking it for "no groups"
    /// would refuse the user and revoke their sessions and tokens over an
    /// outage.
    async fn userinfo_groups(
        &self,
        url: openidconnect::url::Url,
        access: &str,
        sub: &str,
    ) -> Result<Option<Vec<String>>, LoginError> {
        let r = self
            .http
            .get(url)
            .bearer_auth(access)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| LoginError::upstream("userinfo request", e))?;
        if !r.status().is_success() {
            return Err(LoginError::upstream(
                "userinfo request",
                format!("HTTP {}", r.status()),
            ));
        }
        let body = r
            .bytes()
            .await
            .map_err(|e| LoginError::upstream("userinfo request", e))?;
        let v: Value = serde_json::from_slice(&body)
            .map_err(|e| LoginError::upstream("userinfo response (not JSON)", e))?;
        if v.get("sub").and_then(Value::as_str) != Some(sub) {
            return Err(LoginError::upstream(
                "userinfo response",
                "sub doesn't match the ID token",
            ));
        }
        Ok(extract_groups(&v, &self.cfg.groups_claim))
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

async fn login(
    State(st): State<Shared>,
    Query(q): Query<LoginQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = &st.oidc else {
        return (StatusCode::NOT_FOUND, "login is not configured\n").into_response();
    };
    let (url, login) = match oidc.start(safe_next(q.next.as_deref())).await {
        Ok(x) => x,
        Err(e) => return no_store(e.render(Lang::from_headers(&headers))),
    };
    let c = cookies(&st.cfg.public_url);
    let mut r = Redirect::to(&url).into_response();
    // `__Host-` needs Path=/.
    if let Ok(v) = HeaderValue::from_str(&set_cookie(
        &c,
        c.login,
        &login,
        "/",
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
            // Anyone can link to the callback with any text: show only the
            // error code (OAuth codes are plain ASCII words), log the rest.
            tracing::info!(
                error = %e.chars().take(100).collect::<String>(),
                description = %q.error_description.unwrap_or_default().chars().take(300).collect::<String>(),
                "login refused by the identity provider"
            );
            let code: String = e
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(64)
                .collect();
            return Err(LoginError::bad(
                format!("The identity provider refused the login ({code})."),
                format!("Der Identitätsanbieter hat die Anmeldung abgelehnt ({code})."),
            ));
        }
        let (Some(code), Some(state)) = (q.code, q.state) else {
            return Err(LoginError::bad(
                "Login failed: incomplete response.",
                "Anmeldung fehlgeschlagen: unvollständige Antwort.",
            ));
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
                msg_de: format!(
                    "{} darf diesen Dienst nicht nutzen (fehlende Gruppenmitgliedschaft).",
                    user.name
                ),
            });
        }
        let users = users.clone();
        // A fresh session for every login; one this browser still had ends
        // (no session fixation, no orphaned sessions).
        let previous = cookie(&headers, c.session).map(str::to_string);
        let session = tokio::task::spawn_blocking(move || {
            if let Some(p) = previous {
                users.delete_session(&p);
            }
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
                msg_de: "Anmeldung fehlgeschlagen: Speicherfehler.".into(),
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
        Err(e) => e.render(Lang::from_headers(&headers)),
    };
    // The login cookie has done its job either way.
    if let Ok(v) = HeaderValue::from_str(&set_cookie(&c, c.login, "", "/", Some(0))) {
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

    fn oidc() -> Oidc {
        let cfg = OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "c".into(),
            client_secret: None,
            scopes: vec![],
            groups_claim: "groups".into(),
            policy: Policy::default(),
            ca_file: None,
        };
        Oidc::new(cfg, "https://app.example").unwrap()
    }

    #[test]
    fn login_cookie_is_signed_and_expires() {
        let o = oidc();
        let st = |t| LoginState {
            s: "state".into(),
            v: "verifier".into(),
            n: "nonce".into(),
            x: "/me".into(),
            t,
        };
        let c = o.seal(&st(now_secs()));
        assert!(
            c.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch))
        );
        assert_eq!(o.open(&c).unwrap().v, "verifier");
        // Altered body or tag, another instance's key, too old: refused.
        let (body, tag) = c.split_once('.').unwrap();
        let mut forged = serde_json::from_slice::<LoginState>(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(body)
                .unwrap(),
        )
        .unwrap();
        forged.x = "/evil".into();
        let forged_body = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&forged).unwrap());
        assert!(o.open(&format!("{forged_body}.{tag}")).is_none());
        assert!(o.open(&format!("{body}.{}", &tag[1..])).is_none());
        assert!(o.open(body).is_none());
        assert!(oidc().open(&c).is_none());
        assert!(o.open(&o.seal(&st(now_secs() - 601))).is_none());
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; fs_session=abc; b=2".parse().unwrap());
        assert_eq!(cookie(&h, "fs_session"), Some("abc"));
        assert_eq!(cookie(&h, "fs"), None);
    }
}
