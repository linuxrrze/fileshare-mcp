//! End-to-end tests of the user concept: a mock OIDC provider on a local
//! port (discovery, JWKS, token and userinfo endpoints, RS256-signed ID
//! tokens) and the app driven in-process.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use openidconnect::{PrivateSigningKey, core::CoreRsaPrivateSigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::{Config, app, http_tests::state_with, oidc::OidcConfig, users::Policy};

/// Test-only signing key of the mock identity provider.
const TEST_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAnp7LAj/aWpWQ8m5ubt2XcXij3OrtsTgdApIm+yE3kVE6LIpE
Mp82wlU9L9WJXXpzlDlvjH2i/qkaOLhMynSSZM1G7lKQUYb6wP3RD5jg9FWjU7lP
g4vQpWAzsie7Gsiqq4KsKq10M4A7sxPMv2SjUCBMeYwZh5gNvonH6zr2PKgdRDYM
Gbdm2bDSfAXTln2IR9DyCrruUUHEJItdhwkJQKTkUMqEsg4MUcO2zcNFJJuECZKv
DQuHdDIxNxh5HioQdcNKYDvOW3VUiqbx141BoA90KKHJqV/1ee8q6Glx1F4+Ak3L
9fItFeFWzjsrpgtFUTxDtZm46lLgSjtBX0vG9wIDAQABAoIBAAZvhOcTdiWEufvM
FTj0Tqew8F0PPxOYpjyrd19rCpkfxY93EKtJIGykDrZ5IHildjkGV4tIsatJayHw
AFWagzIJzh3vRaG5K0VXRvsuBbqEGvtTonFA4/dBvvc0e3frulj5FUkp/nP0ePec
DwuY5rNijBfGYmbI+Y3Ig0789m6hhyLSwHz7VpaSxA5opZsUzlPOwiCkmJ15wf2E
B+mAj9nwzZ07WaAe4vduJj3E6DgRXocUUjA5ZpHs5zWRr9y9e1Px3dNf+DXh32qq
fSg/URz1HGQwPiqFBm7P9jqJHFXpN+EUyThJlsJt6QKXDVKX2Q6WKFepJh0PcgAq
xPo4JOECgYEA15cLLmlkl7MquaOxlvpG7kAmndHbd4hfeAJkvqfko92x5XgepAgY
ZFQoM49p18esELWeNj9kIGaMv+mAVYzULbtStPXFF/Offx7/IHOUayAH171YPgkl
H9wCAGhHUhcaTXnKjQt0c2pzhGZ6YKif6y3zIt8kY4cj8rKOQ3dDJfECgYEAvFoX
Y1i6ccVACw+GM/iyFeEM047HRg/N14QP9FBqEP/p5F3sAv1JN1D41iVNlhcsoA2v
/klovwTW6nhZ5xCUjif76xQ4LCqYYVrpl4215Ax526TlYidJqmd99l3sIAar16o9
5cGwK3eRTkPuoQwiHoAsDzyPiuWuS+KBRKvAs2cCgYEAlZS/9ki7uaFfMIRJ8GXg
Fug9otx7OHlPO/X1Lm9Q7P0htAPexpKzUdEuP2/u0P9B/Cn3Bs5+yxg76d+54iGf
Ccfhv5qSUGcBL/MysrJetOD5cA94jTpNHsjIPr4bVfKflke9aJUdDAM8+Q0dNblp
k4RDINvP5JpcL8UBff/egBECgYEAlnVhOXsndLqc7jj4e4uutsuP82+av9zgEcjs
9b1G/U1xCXv9jGXIlueX33jtAXiBrVlBvV/mzLCQ/bwmFO6pvOUz2BXOyXk9QIff
EbGiGwncThjrI/0+W2FQvf1JIkwx+ZWE3IRctlxNNrgNZ5jJqJO6nnFCOTJAiV3m
5XRN+wECgYBF7SGkT0+HYkOEW0U1zVLm+EoGVriWlI0IzjsrCPsrCSBDOeMiS0p7
Xk+3hjHK3EX4p8ssVJXQ6y8UdXN2JgAFwQdDX8YZfp6nwW1FPvezI9IzgPvlqoJs
7c28lZ3uICsNz9zvCH03P+iwcAYqQncRE7YqYcDmujSrdn9Q7f0pbw==
-----END RSA PRIVATE KEY-----";

const APP: &str = "app.example";
const ORIGIN: &str = "https://app.example";
const SESSION: &str = "__Host-fs_session";
const LOGIN: &str = "__Host-fs_login";

#[derive(Clone)]
struct Who {
    sub: String,
    name: String,
    /// In the ID token (None: claim absent).
    groups: Option<Vec<String>>,
    /// From the userinfo endpoint.
    userinfo_groups: Option<Vec<String>>,
    /// More ID token claims.
    extra: Value,
}

struct Grant {
    nonce: String,
    challenge: String,
    who: Who,
}

#[derive(Clone)]
struct Idp {
    issuer: String,
    key: Arc<CoreRsaPrivateSigningKey>,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
    /// access token -> who (userinfo)
    access: Arc<Mutex<HashMap<String, Who>>>,
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

impl Idp {
    async fn start() -> Idp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let idp = Idp {
            issuer,
            key: Arc::new(
                CoreRsaPrivateSigningKey::from_pem(
                    TEST_KEY,
                    Some(openidconnect::JsonWebKeyId::new("k1".into())),
                )
                .unwrap(),
            ),
            grants: Arc::default(),
            access: Arc::default(),
        };
        let r = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, r).await.unwrap() });
        idp
    }

    fn jwt(&self, claims: &Value) -> String {
        let head = b64(br#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let body = b64(claims.to_string().as_bytes());
        let msg = format!("{head}.{body}");
        let sig = self
            .key
            .sign(
                &openidconnect::core::CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                msg.as_bytes(),
            )
            .unwrap();
        format!("{msg}.{}", b64(&sig))
    }

    /// The user "logs in" at the provider: answers the authorize request
    /// with a code for `who`, as the redirect back would carry it.
    fn authorize(&self, authorize_url: &str, who: &Who) -> (String, String) {
        let url = openidconnect::url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], format!("{ORIGIN}/auth/callback"));
        let code = crate::store::random_token();
        self.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                nonce: q["nonce"].clone(),
                challenge: q["code_challenge"].clone(),
                who: who.clone(),
            },
        );
        (code, q["state"].clone())
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    let i = &idp.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "userinfo_endpoint": format!("{i}/userinfo"),
        "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    Json(json!({"keys": [serde_json::to_value(idp.key.as_verification_key()).unwrap()]}))
}

async fn token(State(idp): State<Idp>, Form(f): Form<HashMap<String, String>>) -> Response {
    let Some(g) = idp.grants.lock().unwrap().remove(&f["code"]) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    };
    // PKCE: S256(verifier) must equal the challenge
    if b64(&Sha256::digest(f["code_verifier"].as_bytes())) != g.challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    let now = crate::store::now_secs();
    let mut claims = json!({
        "iss": idp.issuer, "aud": "fileshare", "sub": g.who.sub,
        "iat": now, "exp": now + 300, "nonce": g.nonce, "name": g.who.name,
    });
    if let Some(gr) = &g.who.groups {
        claims["groups"] = json!(gr);
    }
    if let Value::Object(extra) = &g.who.extra {
        for (k, v) in extra {
            claims[k] = v.clone();
        }
    }
    let access = crate::store::random_token();
    idp.access
        .lock()
        .unwrap()
        .insert(access.clone(), g.who.clone());
    Json(json!({
        "access_token": access, "token_type": "Bearer", "expires_in": 300,
        "id_token": idp.jwt(&claims),
    }))
    .into_response()
}

async fn userinfo(State(idp): State<Idp>, h: HeaderMap) -> Response {
    let tok = crate::upload::bearer(&h).unwrap_or("").to_string();
    match idp.access.lock().unwrap().get(&tok) {
        Some(w) if w.extra["userinfo_fail"] == true => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Some(w) => Json(json!({"sub": w.sub, "groups": w.userinfo_groups})).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

fn who(sub: &str, groups: &[&str]) -> Who {
    Who {
        sub: sub.into(),
        name: format!("User {sub}"),
        groups: Some(groups.iter().map(|g| g.to_string()).collect()),
        userinfo_groups: None,
        extra: json!({}),
    }
}

fn oidc_cfg(idp: &Idp) -> OidcConfig {
    OidcConfig {
        issuer: idp.issuer.clone(),
        client_id: "fileshare".into(),
        client_secret: Some("s3cret".into()),
        scopes: vec!["profile".into()],
        groups_claim: "groups".into(),
        policy: Policy {
            allowed: vec!["staff".into(), "ops".into()],
            upload: vec!["writers".into(), "ops".into()],
            admin: vec!["ops".into()],
        },
        ca_file: None,
    }
}

struct T {
    app: Router,
    idp: Idp,
    _tmp: tempfile::TempDir,
}

async fn setup(tweak: impl FnOnce(&mut Config)) -> T {
    let idp = Idp::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let o = oidc_cfg(&idp);
    let st = state_with(tmp.path(), |c| {
        c.oidc = Some(o);
        tweak(c);
    });
    T {
        app: app(st),
        idp,
        _tmp: tmp,
    }
}

async fn send(app: &Router, req: Request<Body>) -> Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn text(r: Response) -> String {
    String::from_utf8(to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
}

async fn json_of(r: Response) -> Value {
    let t = text(r).await;
    serde_json::from_str(&t).unwrap_or_else(|_| panic!("not JSON: {t}"))
}

fn set_cookie(r: &Response, name: &str) -> Option<String> {
    r.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_string())
}

/// A request to the app; `session` adds the cookie (and, for writes, the
/// app's own Origin as a browser would).
fn req(method: &str, path: &str, session: Option<&str>, body: Option<Value>) -> Request<Body> {
    let mut r = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, APP);
    if let Some(s) = session {
        r = r.header(header::COOKIE, format!("{SESSION}={s}"));
        if method != "GET" {
            r = r.header(header::ORIGIN, ORIGIN);
        }
    }
    match body {
        Some(b) => r
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => r.body(Body::empty()).unwrap(),
    }
}

fn with_bearer(mut r: Request<Body>, tok: &str) -> Request<Body> {
    r.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {tok}").parse().unwrap(),
    );
    r
}

fn put(name: &str, data: &str) -> Request<Body> {
    Request::put(format!("/api/upload/{name}?format=json"))
        .header(header::HOST, APP)
        .body(Body::from(data.to_string()))
        .unwrap()
}

/// Full login; returns the session cookie value.
async fn login(t: &T, w: &Who) -> Result<String, (StatusCode, String)> {
    login_with(t, w, None).await
}

/// Full login from a browser that may still hold a session cookie.
async fn login_with(t: &T, w: &Who, prev: Option<&str>) -> Result<String, (StatusCode, String)> {
    let r = send(&t.app, req("GET", "/auth/login?next=/me", None, None)).await;
    assert!(r.status().is_redirection(), "{}", r.status());
    let loc = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    assert!(
        loc.starts_with(&format!("{}/authorize?", t.idp.issuer)),
        "{loc}"
    );
    let login_cookie = set_cookie(&r, LOGIN).expect("login cookie");
    let (code, state) = t.idp.authorize(&loc, w);
    let r = send(
        &t.app,
        Request::get(format!("/auth/callback?code={code}&state={state}"))
            .header(header::HOST, APP)
            .header(
                header::COOKIE,
                match prev {
                    Some(p) => format!("{SESSION}={p}; {LOGIN}={login_cookie}"),
                    None => format!("{LOGIN}={login_cookie}"),
                },
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    if !r.status().is_redirection() {
        return Err((r.status(), text(r).await));
    }
    assert_eq!(r.headers()[header::LOCATION], "/me");
    Ok(set_cookie(&r, SESSION).expect("session cookie"))
}

#[tokio::test]
async fn login_roles_and_logout() {
    let t = setup(|_| {}).await;
    // not in OIDC_ALLOWED_GROUPS: refused, no session
    let (status, body) = login(&t, &who("guest", &["guests"])).await.unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("not allowed"), "{body}");

    // staff: may log in, may not upload
    let s = login(&t, &who("ann", &["staff"])).await.unwrap();
    let me = json_of(send(&t.app, req("GET", "/api/me", Some(&s), None)).await).await;
    assert_eq!(me["name"], "User ann");
    assert_eq!(
        (me["upload"].as_bool(), me["admin"].as_bool()),
        (Some(false), Some(false))
    );
    assert_eq!(me["via"], "session");
    let r = send(&t.app, req("PUT", "/api/upload/a.txt", Some(&s), None)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // the main page knows the user
    let page = text(send(&t.app, req("GET", "/", Some(&s), None)).await).await;
    assert!(page.contains("\"name\":\"User ann\""));

    // logout ends the session
    let r = send(&t.app, req("POST", "/auth/logout", Some(&s), None)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        send(&t.app, req("GET", "/api/me", Some(&s), None))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    // /me sends anonymous visitors to the login
    let r = send(&t.app, req("GET", "/me", None, None)).await;
    assert_eq!(r.headers()[header::LOCATION], "/auth/login?next=/me");
}

#[tokio::test]
async fn groups_from_nested_claim_and_userinfo() {
    // Keycloak style: OIDC_GROUPS_CLAIM=realm_access.roles
    let t = setup(|c| c.oidc.as_mut().unwrap().groups_claim = "realm_access.roles".into()).await;
    let mut w = who("kc", &[]);
    w.groups = None;
    w.extra = json!({"realm_access": {"roles": ["ops"]}});
    let s = login(&t, &w).await.unwrap();
    let me = json_of(send(&t.app, req("GET", "/api/me", Some(&s), None)).await).await;
    assert_eq!(me["admin"], true);

    // claim not in the ID token: taken from the userinfo endpoint
    let t = setup(|_| {}).await;
    let mut w = who("bob", &[]);
    w.groups = None;
    w.userinfo_groups = Some(vec!["ops".into()]);
    let s = login(&t, &w).await.unwrap();
    let me = json_of(send(&t.app, req("GET", "/api/me", Some(&s), None)).await).await;
    assert_eq!(me["admin"], true);

    // nowhere: no groups, so not allowed in
    let mut w = who("nobody", &[]);
    w.groups = None;
    assert_eq!(login(&t, &w).await.unwrap_err().0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_csrf_and_forged_tokens_fail() {
    let t = setup(|_| {}).await;
    let r = send(&t.app, req("GET", "/auth/login", None, None)).await;
    let loc = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    let (code, state) = t.idp.authorize(&loc, &who("ann", &["staff"]));
    // callback without the browser's login cookie (login CSRF): refused
    let r = send(
        &t.app,
        Request::get(format!("/auth/callback?code={code}&state={state}"))
            .header(header::HOST, APP)
            .header(header::COOKIE, format!("{LOGIN}=someoneelse"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(set_cookie(&r, SESSION).is_none());
    // a made-up session cookie is nobody
    let r = send(
        &t.app,
        req("GET", "/api/me", Some("aaaaaaaaaaaaaaaaaaaaaaaaaa"), None),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // a made-up access token is refused outright
    let r = send(
        &t.app,
        with_bearer(put("a.txt", "x"), "fsp_aaaaaaaaaa_bbbb"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_hardening() {
    let t = setup(|_| {}).await;
    // The login cookie is __Host- (sibling hosts can't plant one) and signed.
    let r = send(&t.app, req("GET", "/auth/login", None, None)).await;
    let sc = r.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_string();
    assert!(sc.starts_with(&format!("{LOGIN}=")), "{sc}");
    assert!(sc.contains("Path=/;") && sc.contains("Secure") && sc.contains("HttpOnly"));
    assert!(!sc.contains("Domain"));
    let cookie_a = set_cookie(&r, LOGIN).unwrap();
    // A valid login cookie of another login (the attacker's own) doesn't
    // fit this callback's state.
    let r = send(&t.app, req("GET", "/auth/login", None, None)).await;
    let loc = r.headers()[header::LOCATION].to_str().unwrap().to_string();
    let (code, state) = t.idp.authorize(&loc, &who("ann", &["staff"]));
    let r = send(
        &t.app,
        Request::get(format!("/auth/callback?code={code}&state={state}"))
            .header(header::HOST, APP)
            .header(header::COOKIE, format!("{LOGIN}={cookie_a}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(set_cookie(&r, SESSION).is_none());

    // Provider errors show the error code only, not text from the link.
    let r = send(
        &t.app,
        req(
            "GET",
            "/auth/callback?error=access_denied%3Cb%3E&error_description=Call%20%2B49%20now",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let body = text(r).await;
    assert!(body.contains("(access_deniedb)"), "{body}");
    assert!(!body.contains("Call") && !body.contains("<b>"), "{body}");

    // Logging in again replaces the browser's old session.
    let w = who("ops2", &["ops"]);
    let s1 = login(&t, &w).await.unwrap();
    let s2 = login_with(&t, &w, Some(&s1)).await.unwrap();
    assert_ne!(s1, s2);
    let r = send(&t.app, req("GET", "/api/me", Some(&s1), None)).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&t.app, req("GET", "/api/me", Some(&s2), None)).await;
    assert_eq!(r.status(), StatusCode::OK);

    // userinfo down: the login fails (502) instead of counting as "no
    // groups", which would refuse the user and end their sessions.
    let mut w2 = w.clone();
    w2.groups = None;
    w2.extra = json!({"userinfo_fail": true});
    assert_eq!(login(&t, &w2).await.unwrap_err().0, StatusCode::BAD_GATEWAY);
    let r = send(&t.app, req("GET", "/api/me", Some(&s2), None)).await;
    assert_eq!(r.status(), StatusCode::OK);

    // The main page (it shows the user) isn't cached or framed.
    let r = send(&t.app, req("GET", "/", Some(&s2), None)).await;
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers()[header::X_FRAME_OPTIONS], "DENY");
}

#[tokio::test]
async fn descriptions_in_my_list() {
    let t = setup(|_| {}).await;
    let ann = login(&t, &who("ann", &["writers"])).await.unwrap();
    let bob = login(&t, &who("bob", &["writers"])).await.unwrap();
    let ops = login(&t, &who("ops", &["ops"])).await.unwrap();
    let upload = |name: &str, desc: Option<&str>| {
        let q = desc
            .map(|d| format!("&description={}", d.replace(' ', "%20")))
            .unwrap_or_default();
        let mut r = req(
            "PUT",
            &format!("/api/upload/{name}?format=json{q}"),
            Some(&ann),
            None,
        );
        *r.body_mut() = Body::from("x");
        r
    };
    let a = json_of(send(&t.app, upload("index.html", Some("Zebra page"))).await).await;
    json_of(send(&t.app, upload("b.txt", None)).await).await;
    json_of(send(&t.app, upload("c.txt", Some("apple notes"))).await).await;

    // the description is listed, the file name stays as `name`; sorting by
    // name uses what is shown (description, else file name)
    let list = json_of(
        send(
            &t.app,
            req("GET", "/api/me/shares?sort=name", Some(&ann), None),
        )
        .await,
    )
    .await;
    let shown: Vec<String> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            i["description"]
                .as_str()
                .unwrap_or(i["name"].as_str().unwrap())
                .to_string()
        })
        .collect();
    assert_eq!(shown, ["apple notes", "b.txt", "Zebra page"]);
    let zebra = list
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["description"] == "Zebra page")
        .unwrap();
    assert_eq!(zebra["name"], "index.html");

    // the owner renames; empty removes; other users can't, admins can
    let token = a["token"].as_str().unwrap();
    let path = format!("/api/me/shares/{token}");
    let r = send(
        &t.app,
        req(
            "PATCH",
            &path,
            Some(&ann),
            Some(json!({"description": " Website v2 "})),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(json_of(r).await["description"], "Website v2");
    let r = send(
        &t.app,
        req(
            "PATCH",
            &path,
            Some(&bob),
            Some(json!({"description": "mine now"})),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = send(
        &t.app,
        req(
            "PATCH",
            &path,
            Some(&ops),
            Some(json!({"description": "checked by ops"})),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = send(
        &t.app,
        req("PATCH", &path, Some(&ann), Some(json!({"description": ""}))),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let list = json_of(send(&t.app, req("GET", "/api/me/shares", Some(&ann), None)).await).await;
    let it = list
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["token"] == token)
        .unwrap();
    assert!(it.get("description").is_none(), "{it}");
    assert_eq!(it["name"], "index.html");
    // cookie writes still need the app's Origin
    let mut r = req(
        "PATCH",
        &path,
        Some(&ann),
        Some(json!({"description": "x"})),
    );
    r.headers_mut()
        .insert(header::ORIGIN, "https://content.example".parse().unwrap());
    assert_eq!(send(&t.app, r).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cookie_writes_need_own_origin() {
    let t = setup(|_| {}).await;
    let s = login(&t, &who("ops1", &["ops"])).await.unwrap();
    for origin in [
        Some("https://content.example"),
        Some("null"),
        Some("https://evil.example"),
        None,
    ] {
        let mut r = Request::put("/api/upload/a.txt")
            .header(header::HOST, APP)
            .header(header::COOKIE, format!("{SESSION}={s}"));
        if let Some(o) = origin {
            r = r.header(header::ORIGIN, o);
        }
        let r = send(&t.app, r.body(Body::from("x")).unwrap()).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin:?}");
    }
    let r = send(
        &t.app,
        Request::put("/api/upload/a.txt")
            .header(header::HOST, APP)
            .header(header::COOKIE, format!("{SESSION}={s}"))
            .header("sec-fetch-site", "same-origin")
            .body(Body::from("x"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn ownership_tokens_listing_and_cleanup() {
    let t = setup(|c| c.upload_token = Some("shared-upload-token".into())).await;
    let ann = login(&t, &who("ann", &["writers"])).await.unwrap();
    let bob = login(&t, &who("bob", &["writers"])).await.unwrap();
    let ops = login(&t, &who("ops", &["ops"])).await.unwrap();

    // a logged-in writer uploads without the shared UPLOAD_TOKEN
    let mut r = req("PUT", "/api/upload/one.txt?format=json", Some(&ann), None);
    *r.body_mut() = Body::from("1");
    let one = json_of(send(&t.app, r).await).await;
    // an anonymous upload (with the shared token) belongs to nobody
    let anon = send(
        &t.app,
        with_bearer(put("anon.txt", "a"), "shared-upload-token"),
    )
    .await;
    assert_eq!(anon.status(), StatusCode::CREATED);
    let anon = json_of(anon).await;

    // personal access token: created in the browser, shown once
    let r = send(
        &t.app,
        req(
            "POST",
            "/api/me/tokens",
            Some(&ann),
            Some(json!({"name": "ci", "expires": "30d"})),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let tok = json_of(r).await["token"].as_str().unwrap().to_string();
    let r = send(&t.app, with_bearer(put("two.txt", "22"), &tok)).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let two = json_of(r).await;
    // ... a token can't mint tokens, and works where cookies don't (MCP)
    let r = send(
        &t.app,
        with_bearer(
            req("POST", "/api/me/tokens", None, Some(json!({"name": "x"}))),
            &tok,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let me =
        json_of(send(&t.app, with_bearer(req("GET", "/api/me", None, None), &tok)).await).await;
    assert_eq!(me["via"], "token");
    // an upload link created with the token belongs to ann too
    let r = send(
        &t.app,
        with_bearer(req("POST", "/api/drop?expires=1h", None, None), &tok),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let link = json_of(r).await;

    // ann's list: her two shares and the link, sortable
    let v = json_of(
        send(
            &t.app,
            req(
                "GET",
                "/api/me/shares?sort=size&order=asc",
                Some(&ann),
                None,
            ),
        )
        .await,
    )
    .await;
    let names: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Upload link (no files yet)", "one.txt", "two.txt"]);
    let share = v
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "one.txt")
        .unwrap();
    assert_eq!(share["url"], one["share_url"]);
    assert!(share["expires_at"].as_u64().unwrap() > crate::store::now_secs());
    let v = json_of(
        send(
            &t.app,
            req(
                "GET",
                "/api/me/shares?sort=name&order=desc",
                Some(&ann),
                None,
            ),
        )
        .await,
    )
    .await;
    assert_eq!(v[0]["name"], "Upload link (no files yet)");
    assert_eq!(v[2]["name"], "one.txt");
    // bob sees none of it, can't delete it, can't list everyone's
    let v = json_of(send(&t.app, req("GET", "/api/me/shares", Some(&bob), None)).await).await;
    assert_eq!(v.as_array().unwrap().len(), 0);
    let p = format!("/api/me/shares/{}", one["token"].as_str().unwrap());
    assert_eq!(
        send(&t.app, req("DELETE", &p, Some(&bob), None))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&t.app, req("GET", "/api/me/shares?all=1", Some(&bob), None))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    // the admin sees everyone's, incl. anonymous, with owners
    let v = json_of(send(&t.app, req("GET", "/api/me/shares?all=1", Some(&ops), None)).await).await;
    let owners: std::collections::BTreeSet<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["owner"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(owners, ["(anonymous)", "User ann"].map(String::from).into());

    // ann deletes one share
    assert_eq!(
        send(&t.app, req("DELETE", &p, Some(&ann), None))
            .await
            .status(),
        StatusCode::OK
    );
    let content = |url: &Value| {
        url.as_str()
            .unwrap()
            .strip_prefix("https://content.example")
            .unwrap()
            .to_string()
    };
    let r = send(
        &t.app,
        Request::get(content(&one["share_url"]))
            .header(header::HOST, "content.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // bulk "all" removes the rest of hers, nothing of others
    let r = json_of(
        send(
            &t.app,
            req(
                "POST",
                "/api/me/delete",
                Some(&ann),
                Some(json!({"all": true})),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        (r["deleted"].as_u64(), r["closed"].as_u64()),
        (Some(1), Some(1))
    );
    let v = json_of(send(&t.app, req("GET", "/api/me/shares", Some(&ann), None)).await).await;
    assert_eq!(v.as_array().unwrap().len(), 0);
    let up = link["upload_url"]
        .as_str()
        .unwrap()
        .strip_prefix(ORIGIN)
        .unwrap()
        .to_string();
    assert_eq!(
        send(&t.app, req("GET", &up, None, None)).await.status(),
        StatusCode::NOT_FOUND
    );
    let r = send(
        &t.app,
        Request::get(content(&anon["share_url"]))
            .header(header::HOST, "content.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(two["token"].is_string());

    // the admin deletes the anonymous share by bulk selection
    let r = json_of(
        send(
            &t.app,
            req(
                "POST",
                "/api/me/delete",
                Some(&ops),
                Some(json!({"shares": [anon["token"]]})),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(r["deleted"], 1);

    // ann loses her groups at the provider: her next login is refused,
    // and from then on her token is too
    let r = send(&t.app, with_bearer(put("three.txt", "3"), &tok)).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        login(&t, &who("ann", &["guests"])).await.unwrap_err().0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&t.app, with_bearer(put("four.txt", "4"), &tok))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&t.app, req("GET", "/api/me", Some(&ann), None))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let ann = login(&t, &who("ann", &["writers"])).await.unwrap();

    // revoking the token stops it
    let toks = json_of(send(&t.app, req("GET", "/api/me/tokens", Some(&ann), None)).await).await;
    let id = toks[0]["id"].as_str().unwrap();
    assert_eq!(
        send(
            &t.app,
            req("DELETE", &format!("/api/me/tokens/{id}"), Some(&bob), None)
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &t.app,
            req("DELETE", &format!("/api/me/tokens/{id}"), Some(&ann), None)
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&t.app, with_bearer(put("x", "x"), &tok))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn upload_link_shares_belong_to_the_link_owner() {
    let t = setup(|_| {}).await;
    let ann = login(&t, &who("ann", &["writers"])).await.unwrap();
    let link = json_of(send(&t.app, req("POST", "/api/drop", Some(&ann), None)).await).await;
    let up = link["upload_url"]
        .as_str()
        .unwrap()
        .strip_prefix(ORIGIN)
        .unwrap()
        .to_string();
    // the anonymous recipient uploads
    let r = send(
        &t.app,
        Request::put(format!("{up}/in.txt"))
            .header(header::HOST, APP)
            .body(Body::from("hi"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let v = json_of(send(&t.app, req("GET", "/api/me/shares", Some(&ann), None)).await).await;
    let v = v.as_array().unwrap();
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0]["name"], "in.txt");
    assert_eq!(v[0]["link"]["used"], true);
    assert_eq!(v[0]["url"], link["share_url"]);
}

#[tokio::test]
async fn require_login_and_mcp_with_token() {
    let t = setup(|c| {
        c.require_login = true;
        c.mcp_api_key = Some("mcp-key".into());
    })
    .await;
    // anonymous uploads and links are gone ...
    assert_eq!(
        send(&t.app, put("a.txt", "x")).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&t.app, req("POST", "/api/drop", None, None))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let page = text(send(&t.app, req("GET", "/", None, None)).await).await;
    assert!(page.contains("\"uploadAllowed\":false") && page.contains("\"requireLogin\":true"));

    let ann = login(&t, &who("ann", &["writers"])).await.unwrap();
    let r = send(
        &t.app,
        req(
            "POST",
            "/api/me/tokens",
            Some(&ann),
            Some(json!({"name": "agent"})),
        ),
    )
    .await;
    let tok = json_of(r).await["token"].as_str().unwrap().to_string();

    // MCP: the API key still connects, but may not upload anonymously
    let call = |auth: String, id: u64, method: &str, params: Value| {
        Request::post("/mcp")
            .header(header::HOST, APP)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18")
            .header(header::AUTHORIZATION, auth)
            .body(Body::from(
                json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
            ))
            .unwrap()
    };
    async fn rpc(app: &Router, r: Request<Body>) -> (Option<String>, Value) {
        let r = app.clone().oneshot(r).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let sid = r
            .headers()
            .get("mcp-session-id")
            .map(|v| v.to_str().unwrap().to_string());
        let t =
            String::from_utf8(to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        let v = t
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .chain(std::iter::once(t.as_str()))
            .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
            .find(|v| v.get("id").is_some())
            .unwrap_or(Value::Null);
        (sid, v)
    }
    let init = json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}});
    for (auth, ok) in [
        ("Bearer mcp-key".to_string(), false),
        (format!("Bearer {tok}"), true),
    ] {
        let (sid, _) = rpc(&t.app, call(auth.clone(), 1, "initialize", init.clone())).await;
        let with_sid = |mut r: Request<Body>| {
            if let Some(s) = &sid {
                r.headers_mut().insert("mcp-session-id", s.parse().unwrap());
            }
            r
        };
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let mut n = Request::post("/mcp")
            .header(header::HOST, APP)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18")
            .header(header::AUTHORIZATION, auth.clone())
            .body(Body::from(note.to_string()))
            .unwrap();
        n = with_sid(n);
        t.app.clone().oneshot(n).await.unwrap();
        let (_, v) = rpc(
            &t.app,
            with_sid(call(auth.clone(), 2, "tools/call", json!({"name": "create_share", "arguments": {"files": [{"path": "m.txt", "text": "mcp"}]}}))),
        )
        .await;
        let failed = v["result"]["isError"] == true || v.get("error").is_some();
        assert_eq!(!failed, ok, "{auth}: {v}");
        if ok {
            let (_, v) = rpc(
                &t.app,
                with_sid(call(
                    auth.clone(),
                    3,
                    "tools/call",
                    json!({"name": "list_my_shares", "arguments": {}}),
                )),
            )
            .await;
            let list: Value =
                serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(list[0]["name"], "m.txt");

            // Files from disk: prepare_upload, then plain curl without any
            // credentials -- the share still belongs to the token's user.
            let (_, v) = rpc(
                &t.app,
                with_sid(call(
                    auth.clone(),
                    4,
                    "tools/call",
                    json!({"name": "prepare_upload", "arguments": {"expires": "2h", "description": "Logs from disk"}}),
                )),
            )
            .await;
            let prep: Value =
                serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            let url = prep["upload_url"].as_str().unwrap();
            assert!(
                prep["how_to_upload"]["one_file"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!("-T <file> {url}/"))
            );
            let path = url.strip_prefix(ORIGIN).unwrap();
            let r = send(
                &t.app,
                Request::put(format!("{path}/disk.bin"))
                    .header(header::HOST, APP)
                    .body(Body::from("bytes from disk"))
                    .unwrap(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::CREATED);
            let (_, v) = rpc(
                &t.app,
                with_sid(call(
                    auth.clone(),
                    5,
                    "tools/call",
                    json!({"name": "list_my_shares", "arguments": {"sort": "name"}}),
                )),
            )
            .await;
            let list: Value =
                serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            let names: Vec<&str> = list
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["name"].as_str().unwrap_or(""))
                .collect();
            assert!(names.contains(&"disk.bin"), "{list}");
            let disk = list
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["name"] == "disk.bin")
                .unwrap();
            assert_eq!(disk["description"], "Logs from disk");
            let r = send(
                &t.app,
                Request::get(format!("/s/{}/disk.bin", prep["token"].as_str().unwrap()))
                    .header(header::HOST, APP)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert!(r.status().is_success() || r.status().is_redirection());
        }
    }
    // a session cookie alone does not open /mcp
    let mut r = call("Bearer nope".into(), 1, "initialize", init);
    r.headers_mut().remove(header::AUTHORIZATION);
    r.headers_mut()
        .insert(header::COOKIE, format!("{SESSION}={ann}").parse().unwrap());
    assert_eq!(
        t.app.clone().oneshot(r).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn oidc_needs_isolated_content() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    let base = &st.cfg;
    let cfg = Config {
        oidc: Some(OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "x".into(),
            client_secret: None,
            scopes: vec![],
            groups_claim: "groups".into(),
            policy: Policy::default(),
            ca_file: None,
        }),
        content_url: base.public_url.clone(),
        content_host: base.public_host.clone(),
        content_sandbox: false,
        ..base.clone()
    };
    assert!(
        cfg.check().is_err(),
        "single host without sandbox must be refused"
    );
    assert!(
        Config {
            content_sandbox: true,
            ..cfg.clone()
        }
        .check()
        .is_ok()
    );
    // Another port is not another host for cookies.
    let port_only = Config {
        content_url: format!("{}:8443", base.public_url),
        content_host: format!("{}:8443", base.public_host),
        ..cfg.clone()
    };
    assert!(port_only.split_hosts() && !port_only.split_hostnames());
    assert!(
        port_only.check().is_err(),
        "port-only split without sandbox"
    );
    assert!(
        Config {
            content_sandbox: true,
            ..port_only
        }
        .check()
        .is_ok()
    );
    assert!(
        Config {
            require_login: true,
            oidc: None,
            ..base.clone()
        }
        .check()
        .is_err()
    );
    // https for the app and the provider; plain http only on loopback.
    let ok = Config {
        content_sandbox: true,
        ..cfg.clone()
    };
    let with = |public: &str, issuer: &str| {
        let mut c = ok.clone();
        c.public_url = public.into();
        c.oidc.as_mut().unwrap().issuer = issuer.into();
        c.check()
    };
    assert!(with("https://app.example", "https://idp.example").is_ok());
    assert!(with("http://app.example", "https://idp.example").is_err());
    assert!(with("https://app.example", "http://idp.example").is_err());
    for local in [
        "http://localhost:8080",
        "http://127.0.0.1:9000/realms/x",
        "http://[::1]:8080",
    ] {
        assert!(with(local, local).is_ok(), "{local}");
    }
    for fake in [
        "http://localhost.evil.example",
        "http://127.0.0.1@evil.example",
        "http://[::1].evil",
    ] {
        assert!(with("https://app.example", fake).is_err(), "{fake}");
    }
}

#[tokio::test]
async fn sessions_follow_the_latest_login_groups() {
    let t = setup(|_| {}).await;
    // two browsers of one admin
    let a = login(&t, &who("ops1", &["ops"])).await.unwrap();
    let b = login(&t, &who("ops1", &["ops"])).await.unwrap();
    let admin = |s: String| {
        let app = t.app.clone();
        async move {
            json_of(send(&app, req("GET", "/api/me", Some(&s), None)).await).await["admin"]
                .as_bool()
        }
    };
    assert_eq!(admin(a.clone()).await, Some(true));
    // dropped from the admin group: logging in again in browser b takes the
    // rights away in browser a too, not only when a's session ends
    let b2 = login_with(&t, &who("ops1", &["staff"]), Some(&b))
        .await
        .unwrap();
    assert_eq!(admin(b2).await, Some(false));
    assert_eq!(admin(a).await, Some(false));
}
