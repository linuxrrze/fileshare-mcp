//! The logged-in user's own things (session cookie or personal access token).
//!
//! - `GET /me`: page with shares, upload links and tokens
//! - `GET /api/me`: who am I, what may I do
//! - `GET /api/me/shares`: my shares and open upload links;
//!   `?sort=created|expires|size|files|name&order=asc|desc`, admins `&all=1`
//! - `DELETE /api/me/shares/<token>`: delete a share
//! - `DELETE /api/me/links/<token>`: close an upload link
//! - `POST /api/me/delete`: bulk, `{"shares": [...], "links": [...]}` or
//!   `{"all": true}` (all of the caller's own)
//! - `GET|POST /api/me/tokens`, `DELETE /api/me/tokens/<id>`: personal
//!   access tokens (session only: a token can't mint or revoke tokens)

use std::time::{Duration, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};

use crate::{
    Config, Shared,
    access::Access,
    store::{Actor, DeleteError, DropMeta, Meta, Owned},
    users::{Principal, Via},
};

const ME_HTML: &str = include_str!("assets/me.html");

pub fn routes(state: Shared) -> Router {
    Router::new()
        .route("/me", get(page))
        .route("/api/me", get(whoami))
        .route("/api/me/shares", get(list))
        .route(
            "/api/me/shares/{token}",
            delete(delete_share).patch(describe_share),
        )
        .route("/api/me/links/{token}", delete(close_link))
        .route("/api/me/delete", post(bulk_delete))
        .route("/api/me/tokens", get(list_tokens).post(create_token))
        .route("/api/me/tokens/{id}", delete(revoke_token))
        .with_state(state)
}

fn rfc3339(secs: u64) -> String {
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(secs)).to_string()
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The request's user, or a 401 response.
#[allow(clippy::result_large_err)] // only on the cold rejection path
fn user(access: &Access) -> Result<&Principal, Response> {
    access.user.as_ref().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            format!("{}\n", crate::access::LOGIN_MSG),
        )
            .into_response()
    })
}

#[derive(Serialize)]
struct Me<'a> {
    uid: &'a str,
    name: &'a str,
    upload: bool,
    admin: bool,
    /// `session` or `token`.
    via: &'static str,
}

async fn whoami(Extension(access): Extension<Access>) -> Response {
    let u = match user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    no_store(
        Json(Me {
            uid: &u.uid,
            name: &u.name,
            upload: u.roles.upload,
            admin: u.roles.admin,
            via: match u.via {
                Via::Session => "session",
                Via::Pat(_) => "token",
            },
        })
        .into_response(),
    )
}

/// An open upload link as shown with its share or on its own.
#[derive(Serialize, Clone)]
pub struct LinkOut {
    pub upload_token: String,
    pub upload_url: String,
    /// Uploads possible until then.
    pub closes_at: u64,
    /// Has had its first upload (the grace period runs).
    pub used: bool,
}

/// One row of the list: a share, or an upload link nothing was uploaded to.
#[derive(Serialize)]
pub struct Item {
    /// `share` or `link`.
    pub kind: &'static str,
    /// Share token (`share`) or upload token (`link`).
    pub token: String,
    /// Share URL, or the upload URL of an unused link.
    pub url: String,
    /// A short label from the files: the single file, `index.html`'s
    /// share, or N files. Shown when there is no description.
    pub name: String,
    /// The uploader's description, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created: u64,
    /// End of life: when the share is deleted / the link closes.
    pub expires_at: u64,
    pub expires: String,
    pub files: usize,
    pub size: u64,
    /// Open upload link still adding to this share.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkOut>,
    /// Owner's display name (admin view).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

fn share_name(m: &Meta) -> String {
    match m.files.as_slice() {
        [one] => one.path.clone(),
        files if m.find("index.html").is_some() => {
            format!("index.html (+{} files)", files.len() - 1)
        }
        files => match files.first() {
            Some(f) => format!("{} (+{} more)", f.path, files.len() - 1),
            None => "(empty)".into(),
        },
    }
}

fn link_out(cfg: &Config, token: &str, d: &DropMeta) -> LinkOut {
    LinkOut {
        upload_token: token.to_string(),
        upload_url: format!("{}/d/{token}", cfg.public_url),
        closes_at: d.closes_at(),
        used: d.first_upload.is_some(),
    }
}

/// The rows for `owned`, unsorted. `owner_name` resolves a user id for the
/// admin view.
pub fn items(
    cfg: &Config,
    owned: Owned,
    owner_name: impl Fn(Option<&str>) -> Option<String>,
) -> Vec<Item> {
    let mut out = Vec::new();
    // Used links belong to their share's row; unused ones get their own.
    let mut used_links = std::collections::HashMap::new();
    for (t, d) in &owned.links {
        if d.first_upload.is_some() {
            used_links.insert(d.share_token.clone(), link_out(cfg, t, d));
        } else {
            out.push(Item {
                kind: "link",
                token: t.clone(),
                url: format!("{}/d/{t}", cfg.public_url),
                name: "Upload link (no files yet)".into(),
                description: d.description.clone(),
                created: d.created,
                expires_at: d.closes_at(),
                expires: rfc3339(d.closes_at()),
                files: 0,
                size: 0,
                link: Some(link_out(cfg, t, d)),
                owner: owner_name(d.owner.as_deref()),
            });
        }
    }
    for (t, m) in owned.shares {
        out.push(Item {
            kind: "share",
            url: cfg.share_url(&t),
            name: share_name(&m),
            description: m.description.clone(),
            created: m.created,
            expires_at: m.expires_at,
            expires: rfc3339(m.expires_at),
            files: m.files.len(),
            size: m.files.iter().map(|f| f.size).sum(),
            link: used_links.remove(&t),
            owner: owner_name(m.owner.as_deref()),
            token: t,
        });
    }
    out
}

impl Item {
    /// What the list shows: the description, else the name from the files.
    pub fn label(&self) -> &str {
        self.description.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    pub sort: Option<String>,
    pub order: Option<String>,
    pub all: Option<String>,
}

/// Sort rows in place; unknown keys sort by creation, newest first.
pub fn sort_items(v: &mut [Item], sort: Option<&str>, order: Option<&str>) {
    let sort = sort.unwrap_or("created");
    v.sort_by(|a, b| match sort {
        "expires" => a.expires_at.cmp(&b.expires_at),
        "size" => a.size.cmp(&b.size),
        "files" => a.files.cmp(&b.files),
        "name" => a.label().to_lowercase().cmp(&b.label().to_lowercase()),
        _ => a.created.cmp(&b.created),
    });
    let desc = match order {
        Some("asc") => false,
        Some("desc") => true,
        // newest/biggest first by default, but soonest-expiring first
        _ => !matches!(sort, "expires" | "name"),
    };
    if desc {
        v.reverse();
    }
}

/// The user's rows (all users' for an admin with `all`).
pub async fn owned_items(
    st: &Shared,
    u: &Principal,
    all: bool,
    sort: Option<&str>,
    order: Option<&str>,
) -> Result<Vec<Item>, String> {
    if all && !u.roles.admin {
        return Err("only admins may list everyone's shares".into());
    }
    let (store, users, uid) = (st.store.clone(), st.users.clone(), u.uid.clone());
    let owned = tokio::task::spawn_blocking(move || {
        if all {
            store.list_all()
        } else {
            store.list_owned(&uid)
        }
    })
    .await
    .map_err(|e| e.to_string())?;
    let mut v = if all {
        items(&st.cfg, owned, |o| {
            Some(match o {
                Some(uid) => users
                    .user(uid)
                    .map(|u| u.name)
                    .unwrap_or_else(|| uid[..8].to_string()),
                None => "(anonymous)".into(),
            })
        })
    } else {
        items(&st.cfg, owned, |_| None)
    };
    sort_items(&mut v, sort, order);
    Ok(v)
}

async fn list(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Query(q): Query<ListQuery>,
) -> Response {
    let u = match user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let all = q
        .all
        .as_deref()
        .and_then(crate::upload::parse_bool)
        .unwrap_or(false);
    match owned_items(&st, u, all, q.sort.as_deref(), q.order.as_deref()).await {
        Ok(v) => no_store(Json(v).into_response()),
        Err(m) => (StatusCode::FORBIDDEN, format!("{m}\n")).into_response(),
    }
}

fn actor(u: &Principal) -> Actor<'_> {
    if u.roles.admin {
        Actor::Admin
    } else {
        Actor::User(&u.uid)
    }
}

fn delete_reply(r: Result<(), DeleteError>, what: &str) -> Response {
    match r {
        Ok(()) => (StatusCode::OK, format!("{what}\n")).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn delete_share(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Path(token): Path<String>,
) -> Response {
    let u = match user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let r = st.store.delete_as(&token, actor(u));
    if r.is_ok() {
        tracing::info!(uid = %&u.uid[..8], token = %&token[..6], "share deleted by owner");
    }
    delete_reply(r, "deleted")
}

#[derive(Deserialize)]
struct Describe {
    /// Empty or null removes the description.
    description: Option<String>,
}

/// `PATCH /api/me/shares/<token>` `{"description": "..."}`: name a share
/// (its owner, or an admin).
async fn describe_share(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Path(token): Path<String>,
    Json(d): Json<Describe>,
) -> Response {
    let u = match user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let store = st.store.clone();
    let actor_uid = u.uid.clone();
    let admin = u.roles.admin;
    let res = tokio::task::spawn_blocking(move || {
        let actor = if admin {
            Actor::Admin
        } else {
            Actor::User(&actor_uid)
        };
        store.set_description_as(&token, actor, d.description.as_deref())
    })
    .await;
    match res {
        Ok(Ok(description)) => {
            Json(serde_json::json!({ "description": description })).into_response()
        }
        _ => (StatusCode::NOT_FOUND, "not found\n").into_response(),
    }
}

async fn close_link(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Path(token): Path<String>,
) -> Response {
    let u = match user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    delete_reply(st.store.cancel_drop_as(&token, actor(u)), "closed")
}

#[derive(Deserialize, Default)]
struct BulkDelete {
    #[serde(default)]
    shares: Vec<String>,
    #[serde(default)]
    links: Vec<String>,
    /// Everything of the caller's own (never other users', even for admins).
    #[serde(default)]
    all: bool,
}

#[derive(Serialize)]
struct BulkResult {
    deleted: usize,
    closed: usize,
    /// Tokens that were not found (or not the caller's).
    failed: Vec<String>,
}

const MAX_BULK: usize = 10_000;

async fn bulk_delete(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Json(req): Json<BulkDelete>,
) -> Response {
    let u = match user(&access) {
        Ok(u) => u.clone(),
        Err(r) => return r,
    };
    if req.shares.len() + req.links.len() > MAX_BULK {
        return (
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_BULK} items\n"),
        )
            .into_response();
    }
    let store = st.store.clone();
    let res = tokio::task::spawn_blocking(move || {
        let (mut shares, mut links) = (req.shares, req.links);
        if req.all {
            let owned = store.list_owned(&u.uid);
            // Links first, so no upload lands in a share being deleted.
            links.extend(owned.links.into_iter().map(|(t, _)| t));
            shares.extend(owned.shares.into_iter().map(|(t, _)| t));
        }
        // `all` is always the caller's own, even for an admin.
        let who = if req.all {
            Actor::User(&u.uid)
        } else {
            actor(&u)
        };
        let mut r = BulkResult {
            deleted: 0,
            closed: 0,
            failed: Vec::new(),
        };
        for t in links {
            match store.cancel_drop_as(&t, who) {
                Ok(()) => r.closed += 1,
                Err(_) if req.all => {} // used link: goes with its share
                Err(_) => r.failed.push(t),
            }
        }
        for t in shares {
            match store.delete_as(&t, who) {
                Ok(()) => r.deleted += 1,
                Err(_) => r.failed.push(t),
            }
        }
        tracing::info!(uid = %&u.uid[..8], deleted = r.deleted, closed = r.closed, "bulk delete");
        r
    })
    .await;
    match res {
        Ok(r) => Json(r).into_response(),
        Err(e) => {
            tracing::error!("bulk delete: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "storage error\n").into_response()
        }
    }
}

/// Token management needs the browser session: a leaked token must not be
/// able to mint more.
#[allow(clippy::result_large_err)] // only on the cold rejection path
fn session_user(access: &Access) -> Result<&Principal, Response> {
    let u = user(access)?;
    if u.via != Via::Session {
        return Err((
            StatusCode::FORBIDDEN,
            "manage access tokens in the browser (logged in), not with a token\n",
        )
            .into_response());
    }
    Ok(u)
}

#[derive(Serialize)]
struct TokenOut {
    id: String,
    name: String,
    created: u64,
    expires_at: Option<u64>,
    last_used: Option<u64>,
}

async fn list_tokens(State(st): State<Shared>, Extension(access): Extension<Access>) -> Response {
    let u = match session_user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let v: Vec<TokenOut> = st
        .users
        .list_pats(&u.uid)
        .into_iter()
        .map(|p| TokenOut {
            id: p.id,
            name: p.name,
            created: p.created,
            expires_at: p.expires_at,
            last_used: p.last_used,
        })
        .collect();
    no_store(Json(v).into_response())
}

#[derive(Deserialize)]
struct NewToken {
    name: String,
    /// Lifetime like `90d`; default and cap `PAT_MAX_EXPIRY`.
    expires: Option<String>,
}

/// Max tokens per user.
const MAX_TOKENS: usize = 50;

async fn create_token(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Json(req): Json<NewToken>,
) -> Response {
    let u = match session_user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let name = req.name.trim();
    if name.is_empty()
        || name.chars().count() > 100
        || name
            .chars()
            .any(|c| c.is_control() || crate::store::deceptive(c))
    {
        return (
            StatusCode::BAD_REQUEST,
            "name: 1-100 printable characters\n",
        )
            .into_response();
    }
    let ttl = match req
        .expires
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => st.cfg.pat_max_ttl,
        Some(s) => match humantime::parse_duration(s) {
            Ok(d) if !d.is_zero() => d.min(st.cfg.pat_max_ttl),
            _ => return (StatusCode::BAD_REQUEST, "expires: e.g. 30d\n").into_response(),
        },
    };
    if st.users.list_pats(&u.uid).len() >= MAX_TOKENS {
        return (
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_TOKENS} tokens; revoke one first\n"),
        )
            .into_response();
    }
    match st.users.create_pat(&u.uid, name, Some(ttl)) {
        Ok((p, token)) => {
            tracing::info!(uid = %&u.uid[..8], id = %p.id, "access token created");
            no_store(
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "id": p.id,
                        "name": p.name,
                        "token": token,
                        "expires_at": p.expires_at,
                    })),
                )
                    .into_response(),
            )
        }
        Err(e) => {
            tracing::error!("create token: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "storage error\n").into_response()
        }
    }
}

async fn revoke_token(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    Path(id): Path<String>,
) -> Response {
    let u = match session_user(&access) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if st.users.delete_pat(&u.uid, &id) {
        tracing::info!(uid = %&u.uid[..8], id = %id, "access token revoked");
        (StatusCode::OK, "revoked\n").into_response()
    } else {
        (StatusCode::NOT_FOUND, "not found\n").into_response()
    }
}

/// `GET /me`: the page, or off to the login.
async fn page(
    State(st): State<Shared>,
    Extension(access): Extension<Access>,
    headers: HeaderMap,
) -> Response {
    if st.oidc.is_none() {
        return (StatusCode::NOT_FOUND, "login is not configured\n").into_response();
    }
    let Some(u) = access.user.as_ref().filter(|u| u.via == Via::Session) else {
        return Redirect::to("/auth/login?next=/me").into_response();
    };
    let lang = crate::i18n::Lang::from_headers(&headers);
    let conf = serde_json::json!({
        "lang": lang.code(),
        "name": u.name,
        "upload": u.roles.upload,
        "admin": u.roles.admin,
        "publicUrl": st.cfg.public_url,
        "version": env!("CARGO_PKG_VERSION"),
    });
    // The name comes from the identity provider: keep it inert in <script>.
    let conf = conf.to_string().replace('<', "\\u003c");
    let mut r = Html(crate::i18n::page(ME_HTML, lang, &conf)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::VARY,
        HeaderValue::from_static("Accept-Language, Cookie"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    r
}
