//! Upload links ("drops"): someone who may upload creates a link, hands it
//! to someone else, and that person uploads files through it anonymously --
//! no upload token, no network check: the unguessable link is the
//! credential. The files become a share whose URL and delete token only the
//! creator got.
//!
//! - `POST /api/drop`            create (same checks as an upload)
//! - `DELETE /api/drop/<token>`  close the link (`X-Delete-Token`)
//! - `GET /d/<token>`            upload page for the recipient
//! - `POST /d/<token>`           multipart upload (`file`, repeatable)
//! - `PUT /d/<token>/<name>`     raw upload of one file
//!
//! The link works until it expires; once used, it stays open for a grace
//! period (`DROP_GRACE`, 30 minutes) after the first upload, so files can
//! come in several batches, then closes. Files are write-once: a name
//! already uploaded can't be replaced. Uploads run one at a time (an atomic
//! rename claims the link; a concurrent one gets 409). A failed upload (too
//! large, interrupted, ...) changes nothing.

use std::time::{Duration, UNIX_EPOCH};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

use crate::{
    Config, Shared,
    access::Access,
    store::{ClaimError, DeleteError, DropCreated, UploadError, sanitize_path},
    upload::{
        check_upload_auth, multipart_boundary, receive_multipart, receive_raw, ttl, upload_error,
        upload_slot,
    },
};

const DROP_HTML: &str = include_str!("assets/drop.html");

pub fn routes(state: Shared) -> Router {
    Router::new()
        .route("/api/drop", post(create))
        .route("/api/drop/{token}", delete(cancel))
        .route("/d/{token}", get(page).post(upload_multipart))
        .route("/d/{token}/{*name}", put(upload_put))
        // Size is enforced while streaming, against the drop's own limit.
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

fn rfc3339(secs: u64) -> String {
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(secs)).to_string()
}

/// Parameters for a new drop; every one is optional and capped by the
/// server limits.
#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
pub struct DropParams {
    #[schemars(
        description = "How long the upload link works, like `1h`, `7d` (default: server default, capped at server maximum)"
    )]
    pub expires: Option<String>,
    #[schemars(
        description = "How long the uploaded files are kept after the latest upload, like `24h` (default: server default, capped at server maximum)"
    )]
    pub keep: Option<String>,
    #[schemars(
        description = "Max total upload size, like `100M` (default and cap: server MAX_UPLOAD_SIZE)"
    )]
    pub max_size: Option<String>,
    #[schemars(description = "Max number of files (default and cap: server MAX_FILES)")]
    pub max_files: Option<usize>,
    #[schemars(
        description = "Short description of what this is for, shown in the owner's share list (max 200 characters)"
    )]
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Serialize)]
pub struct DropResponse {
    /// Hand this to the person who should upload.
    pub upload_url: String,
    pub upload_token: String,
    pub upload_expires_at: String,
    pub upload_expires_at_unix: u64,
    /// Where the files will be once uploaded (404 until then).
    pub share_url: String,
    pub token: String,
    /// Lifetime of the share, counted from the latest upload.
    pub keep_seconds: u64,
    /// Uploads stay possible this long after the first one.
    pub grace_seconds: u64,
    pub max_size: u64,
    pub max_files: usize,
    /// Closes the link (no more uploads; files already uploaded stay).
    pub cancel_url: String,
    /// Deletes the share (and with it the link).
    pub delete_url: String,
    /// For both cancel_url and delete_url (`X-Delete-Token`).
    pub delete_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn build_response(cfg: &Config, d: &DropCreated) -> DropResponse {
    let m = &d.meta;
    DropResponse {
        upload_url: format!("{}/d/{}", cfg.public_url, d.upload_token),
        upload_token: d.upload_token.clone(),
        upload_expires_at: rfc3339(m.expires_at),
        upload_expires_at_unix: m.expires_at,
        share_url: cfg.share_url(&m.share_token),
        token: m.share_token.clone(),
        keep_seconds: m.keep_secs,
        grace_seconds: m.grace_secs,
        max_size: m.max_size,
        max_files: m.max_files,
        cancel_url: format!("{}/api/drop/{}", cfg.public_url, d.upload_token),
        delete_url: format!("{}/api/share/{}", cfg.public_url, m.share_token),
        delete_token: d.delete_token.clone(),
        description: m.description.clone(),
    }
}

pub enum CreateError {
    Bad(String),
    Io(std::io::Error),
}

/// Create a drop (HTTP and MCP). Authorization is the caller's job.
pub async fn create_drop(
    state: &Shared,
    p: &DropParams,
    owner: Option<String>,
) -> Result<DropResponse, CreateError> {
    let cfg = &state.cfg;
    let window = ttl(cfg, p.expires.as_deref()).map_err(CreateError::Bad)?;
    let keep = ttl(cfg, p.keep.as_deref())
        .map_err(|m| CreateError::Bad(m.replacen("expires", "keep", 1)))?;
    let max_size = match p
        .max_size
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => cfg.max_upload,
        Some(s) => crate::parse_size(s)
            .filter(|&n| n > 0)
            .ok_or_else(|| CreateError::Bad(format!("max_size={s:?}: expected e.g. 100M")))?
            .min(cfg.max_upload),
    };
    let max_files = match p.max_files {
        None => cfg.max_files,
        Some(0) => return Err(CreateError::Bad("max_files must be > 0".into())),
        Some(n) => n.min(cfg.max_files),
    };
    let grace = cfg.drop_grace;
    let store = state.store.clone();
    let description = p.description.clone();
    let d = tokio::task::spawn_blocking(move || {
        store.create_drop_owned(
            window,
            keep,
            grace,
            max_size,
            max_files,
            owner,
            description.as_deref(),
        )
    })
    .await
    .map_err(|e| CreateError::Io(std::io::Error::other(e)))?
    .map_err(CreateError::Io)?;
    Ok(build_response(cfg, &d))
}

#[derive(Deserialize, Default)]
pub struct CreateQuery {
    #[serde(flatten)]
    params: DropParamsQuery,
    format: Option<String>,
}

/// Query-string form of [`DropParams`] (`max_files` arrives as text).
#[derive(Deserialize, Default)]
struct DropParamsQuery {
    expires: Option<String>,
    keep: Option<String>,
    max_size: Option<String>,
    max_files: Option<String>,
    description: Option<String>,
}

/// `POST /api/drop?expires=&keep=&max_size=&max_files=&description=`: JSON reply,
/// `?format=text` for just the upload URL.
async fn create(
    State(state): State<Shared>,
    Extension(access): Extension<Access>,
    Query(q): Query<CreateQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_upload_auth(&state.cfg, &access, &headers) {
        return r;
    }
    let max_files = match q.params.max_files.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(v) => match v.parse() {
            Ok(n) => Some(n),
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "max_files: not a number\n").into_response();
            }
        },
    };
    let p = DropParams {
        expires: q.params.expires,
        keep: q.params.keep,
        max_size: q.params.max_size,
        max_files,
        description: q.params.description,
    };
    match create_drop(&state, &p, access.owner()).await {
        Ok(r) => {
            tracing::info!(drop = %&r.upload_token[..6], token = %&r.token[..6], client = %access, "upload link created");
            if q.format.as_deref() == Some("text") {
                let mut resp = format!("{}\n", r.upload_url).into_response();
                let h = resp.headers_mut();
                for (k, v) in [
                    ("x-share-url", &r.share_url),
                    ("x-delete-token", &r.delete_token),
                    ("x-expires-at", &r.upload_expires_at),
                ] {
                    if let Ok(v) = HeaderValue::from_str(v) {
                        h.insert(k, v);
                    }
                }
                resp
            } else {
                (StatusCode::CREATED, Json(r)).into_response()
            }
        }
        Err(CreateError::Bad(m)) => (StatusCode::BAD_REQUEST, format!("{m}\n")).into_response(),
        Err(CreateError::Io(e)) => upload_error(UploadError::Io(e)),
    }
}

/// `DELETE /api/drop/<token>` with `X-Delete-Token`: close the link.
async fn cancel(
    State(state): State<Shared>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(dt) = headers.get("x-delete-token").and_then(|v| v.to_str().ok()) else {
        return (StatusCode::BAD_REQUEST, "X-Delete-Token header required\n").into_response();
    };
    match state.store.cancel_drop(&token, dt) {
        Ok(()) => (StatusCode::OK, "cancelled\n").into_response(),
        Err(DeleteError::NotFound) => {
            (StatusCode::NOT_FOUND, "not found, expired or closed\n").into_response()
        }
        Err(DeleteError::Forbidden) => {
            (StatusCode::FORBIDDEN, "wrong delete token\n").into_response()
        }
    }
}

const GONE: &str = "This upload link is unknown, expired or closed.\n";

/// Headers for everything under `/d/`: the URL is the secret.
fn private(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /d/<token>`: the recipient's upload page.
async fn page(
    State(state): State<Shared>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    let lang = crate::i18n::Lang::from_headers(&headers);
    let Some((m, files)) = state.store.drop_status(&token) else {
        // People open this page in a browser: answer in their language.
        let gone = lang.pick(
            GONE,
            "Dieser Upload-Link ist unbekannt, abgelaufen oder geschlossen.\n",
        );
        let mut r = (StatusCode::NOT_FOUND, gone.to_string()).into_response();
        r.headers_mut().insert(
            header::CONTENT_LANGUAGE,
            HeaderValue::from_static(lang.code()),
        );
        r.headers_mut().insert(
            header::VARY,
            HeaderValue::from_static("Accept-Language, Cookie"),
        );
        return private(r);
    };
    let conf = serde_json::json!({
        "lang": lang.code(),
        "maxSize": m.max_size,
        "maxFiles": m.max_files,
        "closesAt": m.closes_at(),
        "used": m.first_upload.is_some(),
        "graceSeconds": m.grace_secs,
        "uploaded": files.iter().map(|f| serde_json::json!({"path": f.path, "size": f.size})).collect::<Vec<_>>(),
    });
    // File names are the uploader's own input: escaping `<` keeps them
    // inert inside <script> (no `</script>`); the page inserts them as text.
    let conf = conf.to_string().replace('<', "\\u003c");
    let mut r = Html(crate::i18n::page(DROP_HTML, lang, &conf)).into_response();
    r.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Accept-Language, Cookie"),
    );
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    private(r)
}

fn claim_error(e: ClaimError) -> Response {
    private(match e {
        ClaimError::NotFound => (StatusCode::NOT_FOUND, GONE).into_response(),
        ClaimError::Busy => (
            StatusCode::CONFLICT,
            "Another upload to this link is in progress.\n",
        )
            .into_response(),
    })
}

#[derive(Serialize)]
struct Received {
    path: String,
    size: u64,
}

#[derive(Serialize)]
struct UploadDone {
    message: String,
    /// This upload.
    files: Vec<Received>,
    total: u64,
    /// Further uploads are possible until then.
    closes_at: String,
    closes_at_unix: u64,
    /// Everything uploaded through the link so far.
    uploaded_files: usize,
    uploaded_bytes: u64,
}

/// Common part of both upload forms: claim, stage, receive, commit.
/// The reply names what was received -- never the share URL, which only the
/// link's creator gets.
#[allow(clippy::result_large_err)] // only on the cold rejection path
async fn receive(
    state: &Shared,
    access: Access,
    token: &str,
    recv: impl AsyncFnOnce(&mut crate::store::Staging) -> Result<(), UploadError>,
) -> Result<UploadDone, Response> {
    let _slot = upload_slot(state)?;
    let claim = state.store.claim_drop(token).map_err(claim_error)?;
    let mut st = match state.store.begin_drop(&claim) {
        Ok(s) => s,
        Err(e) => {
            state.store.release_drop(claim);
            return Err(upload_error(e.into()));
        }
    };
    if let Err(e) = recv(&mut st).await {
        state.store.abort(st);
        state.store.release_drop(claim);
        return Err(private(upload_error(e)));
    }
    let store = state.store.clone();
    let up = tokio::task::spawn_blocking(move || store.commit_drop(st, claim))
        .await
        .map_err(|e| upload_error(UploadError::Io(std::io::Error::other(e))))?
        .map_err(|e| private(upload_error(e)))?;
    tracing::info!(drop = %&token[..6], files = up.files.len(), client = %access, "upload link used");
    let closes = rfc3339(up.closes_at);
    Ok(UploadDone {
        message: format!("Upload complete. More files can be added until {closes}."),
        total: up.files.iter().map(|f| f.size).sum(),
        files: up
            .files
            .into_iter()
            .map(|f| Received {
                path: f.path,
                size: f.size,
            })
            .collect(),
        closes_at: closes,
        closes_at_unix: up.closes_at,
        uploaded_files: up.total_files,
        uploaded_bytes: up.total_bytes,
    })
}

/// `POST /d/<token>` (multipart, `file` repeatable). Other fields such as
/// `expires` are ignored: the creator set the limits.
async fn upload_multipart(
    State(state): State<Shared>,
    Extension(access): Extension<Access>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let boundary = match multipart_boundary(&headers) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let cfg = &state.cfg;
    let res = receive(&state, access, &token, async |st| {
        let (max, n) = (st.max_total(), st.max_files());
        receive_multipart(cfg, boundary, body, st, max, n)
            .await
            .map(|_| ())
    })
    .await;
    match res {
        Ok(done) => private((StatusCode::CREATED, Json(done)).into_response()),
        Err(r) => r,
    }
}

/// `PUT /d/<token>/<name>` with the raw body (`curl -T file URL/`).
async fn upload_put(
    State(state): State<Shared>,
    Extension(access): Extension<Access>,
    Path((token, name)): Path<(String, String)>,
    body: Body,
) -> Response {
    let Some(rel) = sanitize_path(&name) else {
        return (StatusCode::BAD_REQUEST, "invalid file name\n").into_response();
    };
    let cfg = &state.cfg;
    let res = receive(&state, access, &token, async |st| {
        receive_raw(cfg, body, st, &rel).await
    })
    .await;
    match res {
        Ok(done) => private(
            (
                StatusCode::CREATED,
                format!("received {rel} ({} bytes)\n{}\n", done.total, done.message),
            )
                .into_response(),
        ),
        Err(r) => r,
    }
}
