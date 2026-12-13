//! HTTP-level tests: requests go through the full router (Host routing,
//! upload API, content serving, MCP incl. auth) without opening a socket.

use std::time::Duration;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{AppState, Config, Shared, app, store::Store, upload};

const APP: &str = "app.example";
const CONTENT: &str = "content.example";

pub fn state_with(dir: &std::path::Path, tweak: impl FnOnce(&mut Config)) -> Shared {
    let mut cfg = Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.to_string_lossy().into(),
        public_url: format!("https://{APP}"),
        content_url: format!("https://{CONTENT}"),
        public_host: APP.into(),
        content_host: CONTENT.into(),
        default_expiry: Duration::from_secs(3600),
        max_expiry: Duration::from_secs(86400),
        max_upload: 1 << 20,
        max_files: 100,
        upload_idle_timeout: Duration::from_secs(5),
        upload_max_duration: Duration::from_secs(3600),
        max_concurrent_uploads: 4,
        content_sandbox: true,
        upload_token: None,
        mcp_api_key: None,
        mcp_allowed_hosts: vec![],
        write_nets: vec![],
        trusted_proxies: vec![],
        mcp_max_read: 1 << 20,
        mcp_max_body: 1 << 20,
        sweep_interval: Duration::from_secs(60),
        drop_grace: Duration::from_secs(1800),
        oidc: None,
        require_login: false,
        session_ttl: Duration::from_secs(3600),
        pat_max_ttl: Duration::from_secs(86400 * 365),
    };
    tweak(&mut cfg);
    cfg.check().unwrap();
    AppState::new(cfg, Store::new(dir).unwrap()).unwrap()
}

pub async fn send(app: &Router, req: Request<Body>) -> Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn body_string(r: Response) -> String {
    String::from_utf8(to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
}

fn get(host: &str, path: &str) -> Request<Body> {
    Request::get(path)
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap()
}

/// Absolute share/file URL -> path on the content host.
fn content_path(url: &str) -> String {
    url.strip_prefix(&format!("https://{CONTENT}"))
        .expect("content URL")
        .to_string()
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        for (name, data) in entries {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

const BOUNDARY: &str = "fileshareTESTboundary";

/// multipart/form-data body from (field, filename, data) parts.
fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    for (name, filename, data) in parts {
        b.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match filename {
            Some(f) => b.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\n\
                     Content-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => b.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        b.extend_from_slice(data);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    b
}

fn post_multipart(body: Vec<u8>, auth: Option<&str>) -> Request<Body> {
    let mut r = Request::post("/api/upload")
        .header(header::HOST, APP)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        );
    if let Some(a) = auth {
        r = r.header(header::AUTHORIZATION, a);
    }
    r.body(Body::from(body)).unwrap()
}

fn put(name: &str, query: &str, data: &[u8]) -> Request<Body> {
    Request::put(format!("/api/upload/{name}{query}"))
        .header(header::HOST, APP)
        .body(Body::from(data.to_vec()))
        .unwrap()
}

// ---------------------------------------------------------------- routing

#[tokio::test]
async fn host_routing() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    let mut stg = st.store.begin(100, 10).unwrap();
    stg.put_bytes("index.html", b"<h1>x</h1>").unwrap();
    let c = st.store.commit(stg, Duration::from_secs(60)).unwrap();
    let app = app(st);
    let share = format!("/s/{}/", c.token);

    let r = send(&app, get(CONTENT, &share)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        r.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );

    let r = send(&app, get(APP, &share)).await;
    assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        r.headers()[header::LOCATION],
        format!("https://{CONTENT}{share}").as_str()
    );

    assert_eq!(
        send(&app, get(CONTENT, "/")).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&app, get(CONTENT, "/mcp")).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(send(&app, get(APP, "/")).await.status(), StatusCode::OK);
    assert_eq!(
        send(&app, get(CONTENT, "/healthz")).await.status(),
        StatusCode::OK
    );
    let bogus = "/s/aaaaaaaaaaaaaaaaaaaaaaaaaa/";
    assert_eq!(
        send(&app, get(CONTENT, bogus)).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[test]
fn ttl_clamped() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    assert_eq!(
        upload::ttl(&st.cfg, None).unwrap(),
        Duration::from_secs(3600)
    );
    assert_eq!(
        upload::ttl(&st.cfg, Some("30m")).unwrap(),
        Duration::from_secs(1800)
    );
    assert_eq!(
        upload::ttl(&st.cfg, Some("90d")).unwrap(),
        Duration::from_secs(86400)
    );
    assert!(upload::ttl(&st.cfg, Some("soon")).is_err());
    assert!(upload::ttl(&st.cfg, Some("0s")).is_err());
}

// ----------------------------------------------------------------- upload

#[tokio::test]
async fn put_upload_serve_and_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));

    let r = send(&app, put("note.txt", "?expires=1h", b"hallo")).await;
    assert_eq!(r.status(), StatusCode::OK);
    let delete_token = r.headers()["x-delete-token"].to_str().unwrap().to_string();
    let url = body_string(r).await.trim().to_string();
    assert!(url.ends_with("/note.txt"), "{url}");

    // served inline with the hardening headers
    let r = send(&app, get(CONTENT, &content_path(&url))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    assert!(h.get(header::CONTENT_DISPOSITION).is_none());
    assert_eq!(body_string(r).await, "hallo");

    // ?download=1 -> attachment
    let r = send(
        &app,
        get(CONTENT, &format!("{}?download=1", content_path(&url))),
    )
    .await;
    assert!(
        r.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );

    // delete: header required, wrong token refused, right token works
    let token = url.split("/s/").nth(1).unwrap().split('/').next().unwrap();
    let del = |t: Option<&str>| {
        let mut r = Request::delete(format!("/api/share/{token}")).header(header::HOST, APP);
        if let Some(t) = t {
            r = r.header("x-delete-token", t);
        }
        r.body(Body::empty()).unwrap()
    };
    assert_eq!(
        send(&app, del(None)).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, del(Some("wrong"))).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, del(Some(&delete_token))).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get(CONTENT, &content_path(&url))).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn multipart_upload_with_paths_and_json_reply() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let body = multipart(&[
        ("expires", None, b"2h"),
        ("file", Some("index.html"), b"<img src=\"img/a.png\">"),
        ("file", Some("img/a.png"), b"PNG"),
    ]);
    let r = send(&app, post_multipart(body, None)).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let j: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(
        j["url"], j["share_url"],
        "index.html share links to the root"
    );
    assert_eq!(j["files"].as_array().unwrap().len(), 2);
    let ttl = j["expires_at_unix"].as_u64().unwrap() - crate::store::now_secs();
    assert!((7100..=7200).contains(&ttl), "{ttl}");

    let root = content_path(j["share_url"].as_str().unwrap());
    let r = send(&app, get(CONTENT, &root)).await;
    assert_eq!(body_string(r).await, "<img src=\"img/a.png\">");
    let r = send(&app, get(CONTENT, &format!("{root}img/a.png"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
}

#[tokio::test]
async fn zip_site_is_unpacked_and_unsafe_names_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));

    let z = zip_bytes(&[
        ("site/index.html", b"<h1>hi</h1>"),
        ("site/img/a.png", b"PNG"),
    ]);
    let r = send(&app, put("site.zip", "?format=json", &z)).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let j: Value = serde_json::from_str(&body_string(r).await).unwrap();
    let mut paths: Vec<_> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, ["img/a.png", "index.html"]);

    // unpack=0 keeps the archive as is
    let r = send(&app, put("site.zip", "?format=json&unpack=0", &z)).await;
    let j: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(j["files"][0]["path"], "site.zip");

    let evil = zip_bytes(&[("../evil.txt", b"x")]);
    let r = send(&app, put("evil.zip", "", &evil)).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(!tmp.path().join("evil.txt").exists());

    // nothing half-written left behind by the failed upload
    let leftovers = std::fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
        .count();
    assert_eq!(leftovers, 0);
}

#[tokio::test]
async fn upload_size_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| c.max_upload = 10));
    let r = send(&app, put("big.bin", "", &[0u8; 11])).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = send(&app, put("ok.bin", "", &[0u8; 10])).await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn upload_token_required_when_set() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.upload_token = Some("up-secret".into())
    }));
    let body = || multipart(&[("file", Some("a.txt"), b"x")]);

    let r = send(&app, post_multipart(body(), None)).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&app, post_multipart(body(), Some("Bearer wrong"))).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&app, put("a.txt", "", b"x")).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = send(&app, post_multipart(body(), Some("Bearer up-secret"))).await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // the page tells the browser to ask for the token
    let page = body_string(send(&app, get(APP, "/")).await).await;
    assert!(page.contains("\"tokenRequired\":true"));
}

// -------------------------------------------------------------------- MCP

/// Minimal streamable-HTTP MCP client over the in-process router.
struct Mcp {
    app: Router,
    auth: Vec<(&'static str, String)>,
    session: Option<String>,
    id: u64,
}

impl Mcp {
    fn new(app: &Router, auth: &[(&'static str, &str)]) -> Self {
        Self {
            app: app.clone(),
            auth: auth.iter().map(|(k, v)| (*k, v.to_string())).collect(),
            session: None,
            id: 0,
        }
    }

    fn request(&self, body: &Value, origin: Option<&str>) -> Request<Body> {
        let mut r = Request::post("/mcp")
            .header(header::HOST, APP)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18");
        for (k, v) in &self.auth {
            r = r.header(*k, v);
        }
        if let Some(s) = &self.session {
            r = r.header("mcp-session-id", s);
        }
        if let Some(o) = origin {
            r = r.header(header::ORIGIN, o);
        }
        r.body(Body::from(body.to_string())).unwrap()
    }

    async fn raw(&self, body: &Value, origin: Option<&str>) -> Response {
        send(&self.app, self.request(body, origin)).await
    }

    /// JSON-RPC result/error object out of a JSON or SSE response.
    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let body = json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params});
        let r = self.raw(&body, None).await;
        assert_eq!(r.status(), StatusCode::OK, "{method}");
        if let Some(s) = r.headers().get("mcp-session-id") {
            self.session = Some(s.to_str().unwrap().to_string());
        }
        let text = body_string(r).await;
        text.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .chain(std::iter::once(text.trim()))
            .filter_map(|d| serde_json::from_str::<Value>(d).ok())
            .find(|v| v.get("id") == Some(&json!(self.id)))
            .unwrap_or_else(|| panic!("no JSON-RPC reply in {text:?}"))
    }

    async fn init(&mut self) {
        let r = self
            .rpc(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}),
            )
            .await;
        assert_eq!(r["result"]["serverInfo"]["name"], "fileshare");
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(self.raw(&note, None).await.status().is_success());
    }

    async fn call(&mut self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await
    }
}

fn tool_json(reply: &Value) -> Value {
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text content in {reply}"));
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn mcp_requires_api_key_when_set() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.mcp_api_key = Some("k3y".into())
    }));
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}}});

    for auth in [
        vec![],
        vec![("authorization", "Bearer wrong")],
        vec![("x-api-key", "wrong")],
        vec![("authorization", "k3y")], // scheme missing
    ] {
        let r = Mcp::new(&app, &auth).raw(&init, None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
        assert_eq!(r.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }
    for auth in [
        [("authorization", "Bearer k3y")],
        [("authorization", "bearer k3y")],
        [("x-api-key", "k3y")],
    ] {
        let mut c = Mcp::new(&app, &auth);
        c.init().await;
        let tools = c.rpc("tools/list", json!({})).await;
        let mut names: Vec<_> = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "create_drop",
                "create_share",
                "delete_share",
                "list_my_shares",
                "list_share",
                "prepare_upload",
                "read_file"
            ]
        );
    }
}

#[tokio::test]
async fn mcp_rejects_foreign_origin_and_host() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let c = Mcp::new(&app, &[]);
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}}});

    // uploaded HTML on the content host must not drive /mcp
    let r = c.raw(&init, Some(&format!("https://{CONTENT}"))).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = c.raw(&init, Some("https://evil.example")).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = c.raw(&init, Some(&format!("https://{APP}"))).await;
    assert_eq!(r.status(), StatusCode::OK);

    // DNS rebinding: unknown Host
    let mut req = c.request(&init, None);
    req.headers_mut()
        .insert(header::HOST, "attacker.example".parse().unwrap());
    assert_ne!(send(&app, req).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn mcp_create_read_list_delete_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let mut c = Mcp::new(&app, &[]);
    c.init().await;

    let created = tool_json(
        &c.call(
            "create_share",
            json!({"expires": "1h", "files": [
                {"path": "index.html", "text": "<h1>MCP</h1><img src=\"p.png\">"},
                {"path": "p.png", "base64": "iVBORw0KGgo="}
            ]}),
        )
        .await,
    );
    let share_url = created["share_url"].as_str().unwrap().to_string();
    let delete_token = created["delete_token"].as_str().unwrap().to_string();

    // the share is reachable over plain HTTP on the content host
    let r = send(&app, get(CONTENT, &content_path(&share_url))).await;
    assert_eq!(body_string(r).await, "<h1>MCP</h1><img src=\"p.png\">");

    // read_file: share URL alone resolves to index.html; images as image content
    let r = c.call("read_file", json!({"url": share_url})).await;
    assert_eq!(
        r["result"]["content"][0]["resource"]["text"],
        "<h1>MCP</h1><img src=\"p.png\">"
    );
    let r = c
        .call("read_file", json!({"url": format!("{share_url}p.png")}))
        .await;
    assert_eq!(r["result"]["content"][0]["type"], "image");
    assert_eq!(r["result"]["content"][0]["data"], "iVBORw0KGgo=");

    let listed = tool_json(&c.call("list_share", json!({"share": share_url})).await);
    assert_eq!(listed["files"].as_array().unwrap().len(), 2);

    // bad input is an error, not a crash
    let r = c
        .call(
            "create_share",
            json!({"files": [{"path": "../x", "text": "x"}]}),
        )
        .await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );

    let r = c
        .call(
            "delete_share",
            json!({"share": share_url, "delete_token": "wrong"}),
        )
        .await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
    let r = c
        .call(
            "delete_share",
            json!({"share": share_url, "delete_token": delete_token}),
        )
        .await;
    assert_eq!(r["result"]["content"][0]["text"], "deleted");
    let r = send(&app, get(CONTENT, &content_path(&share_url))).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mcp_upload_refused_when_upload_token_but_no_mcp_key() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.upload_token = Some("up".into())
    }));
    let mut c = Mcp::new(&app, &[]);
    c.init().await;
    let r = c
        .call(
            "create_share",
            json!({"files": [{"path": "a.txt", "text": "x"}]}),
        )
        .await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
}

// ------------------------------------------------- resource limits (DoS)

fn staging_dirs(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .count()
}

fn post_raw_multipart(body: Body) -> Request<Body> {
    Request::post("/api/upload")
        .header(header::HOST, APP)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .unwrap()
}

#[tokio::test]
async fn multipart_text_fields_and_part_headers_are_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));

    // `expires` used to be read into memory without any limit
    let huge = vec![b'9'; 64 * 1024];
    let r = send(
        &app,
        post_multipart(
            multipart(&[("expires", None, &huge), ("file", Some("a.txt"), b"x")]),
            None,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("too large"));

    // unknown fields are capped the same way
    let r = send(
        &app,
        post_multipart(multipart(&[("junk", None, &huge)]), None),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // a part header block that never ends is cut off early
    let mut raw = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\nX-Pad: "
    )
    .into_bytes();
    raw.extend(std::iter::repeat_n(b'h', 100_000));
    let r = send(&app, post_raw_multipart(Body::from(raw))).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("part headers exceed"));

    // not multipart at all
    let r = send(
        &app,
        Request::post("/api/upload")
            .header(header::HOST, APP)
            .body(Body::from("x"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(staging_dirs(tmp.path()), 0);
}

#[tokio::test]
async fn file_count_is_capped_on_every_upload_path() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| c.max_files = 3));

    // multipart: 4 empty files
    let names = ["a", "b", "c", "d"];
    let parts: Vec<_> = names.iter().map(|n| ("file", Some(*n), &b""[..])).collect();
    let r = send(&app, post_multipart(multipart(&parts), None)).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("too many files"));
    let r = send(&app, post_multipart(multipart(&parts[..3]), None)).await;
    assert_eq!(r.status(), StatusCode::CREATED);

    // zip: more central-directory entries than 2 * max_files is refused
    // before the archive is parsed; 4 files (<= 6 entries) hit the file cap
    let many: Vec<(String, Vec<u8>)> = (0..7).map(|i| (format!("f{i}"), vec![])).collect();
    let refs: Vec<(&str, &[u8])> = many
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let r = send(&app, put("many.zip", "", &zip_bytes(&refs))).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("more than 6 entries"));
    let r = send(&app, put("four.zip", "", &zip_bytes(&refs[..4]))).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("too many files"));

    // MCP
    let mut c = Mcp::new(&app, &[]);
    c.init().await;
    let files: Vec<Value> = names
        .iter()
        .map(|n| json!({"path": n, "text": ""}))
        .collect();
    let r = c.call("create_share", json!({ "files": files })).await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
    assert_eq!(staging_dirs(tmp.path()), 0);
}

#[tokio::test]
async fn stalled_upload_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.upload_idle_timeout = Duration::from_millis(200)
    }));
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    tx.send(Ok("first bytes".into())).await.unwrap();
    let body = Body::from_stream(tokio_stream_from(rx));
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        send(&app, put("slow.bin", "", b"").map_body(body)),
    )
    .await
    .expect("upload must not hang");
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("no data for"));
    drop(tx);
    assert_eq!(staging_dirs(tmp.path()), 0);
}

#[tokio::test]
async fn concurrent_uploads_are_limited() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| c.max_concurrent_uploads = 1));
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    let slow = tokio::spawn({
        let app = app.clone();
        async move {
            send(
                &app,
                put("slow.bin", "", b"").map_body(Body::from_stream(tokio_stream_from(rx))),
            )
            .await
        }
    });
    tx.send(Ok("x".into())).await.unwrap();
    // let the first upload take the only slot
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = send(&app, put("b.txt", "", b"y")).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(tx); // finish the first upload -> slot is free again
    assert_eq!(slow.await.unwrap().status(), StatusCode::OK);
    let r = send(&app, put("b.txt", "", b"y")).await;
    assert_eq!(r.status(), StatusCode::OK);
}

/// mpsc receiver -> Stream (no tokio-stream dependency).
fn tokio_stream_from<T: Send + 'static>(
    rx: tokio::sync::mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> + Send + 'static {
    futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) })
}

trait MapBody {
    fn map_body(self, body: Body) -> Request<Body>;
}
impl MapBody for Request<Body> {
    fn map_body(self, body: Body) -> Request<Body> {
        self.map(|_| body)
    }
}

// ---------------------------------------------------- content isolation

#[tokio::test]
async fn shares_are_sandboxed() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    let mut stg = st.store.begin(100, 10).unwrap();
    stg.put_bytes("page.html", b"<script>1</script>").unwrap();
    let c = st.store.commit(stg, Duration::from_secs(60)).unwrap();
    let app = app(st);
    let file = send(&app, get(CONTENT, &format!("/s/{}/page.html", c.token))).await;
    let csp = file.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.starts_with("sandbox ") && csp.contains("allow-scripts"));
    assert!(!csp.contains("allow-same-origin"));
    assert_eq!(file.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let list = send(&app, get(CONTENT, &format!("/s/{}/", c.token))).await;
    assert!(list.headers().contains_key(header::CONTENT_SECURITY_POLICY));

    // CONTENT_SANDBOX=false turns it off
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |c| c.content_sandbox = false);
    let mut stg = st.store.begin(100, 10).unwrap();
    stg.put_bytes("page.html", b"x").unwrap();
    let c = st.store.commit(stg, Duration::from_secs(60)).unwrap();
    let app = crate::app(st);
    let r = send(&app, get(CONTENT, &format!("/s/{}/page.html", c.token))).await;
    assert!(!r.headers().contains_key(header::CONTENT_SECURITY_POLICY));
}

#[tokio::test]
async fn upload_page_keeps_token_per_tab_on_unsandboxed_single_host() {
    let page = |tweak: fn(&mut Config)| async move {
        let tmp = tempfile::tempdir().unwrap();
        let st = state_with(tmp.path(), tweak);
        body_string(send(&app(st), get(APP, "/")).await).await
    };
    assert!(page(|_| {}).await.contains("\"persistToken\":true"));
    let single_unsandboxed = page(|c| {
        c.content_url = c.public_url.clone();
        c.content_host = c.public_host.clone();
        c.content_sandbox = false;
        c.mcp_api_key = Some("k".repeat(32));
    })
    .await;
    assert!(single_unsandboxed.contains("\"persistToken\":false"));
}

#[tokio::test]
async fn mcp_storage_errors_are_generic() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::create_dir(tmp.path().join("root-check")).is_ok() {
        return; // running as root: permissions aren't enforced
    }
    let mut c = Mcp::new(&app, &[]);
    c.init().await;
    let r = c
        .call(
            "create_share",
            json!({"files": [{"path": "a.txt", "text": "x"}]}),
        )
        .await;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = r.to_string();
    assert!(text.contains("failed on the server"), "{r}");
    assert!(!text.contains("os error"), "{r}");
}

// ------------------------------------------- network-based write access

const PROXY: &str = "172.20.0.2";

/// `app()` with internal = 10.0.0.0/8 and a trusted proxy at `PROXY`.
fn app_with_nets(dir: &std::path::Path) -> Router {
    app_with(dir, "10.0.0.0/8", PROXY)
}

/// `app()` with the given WRITE_ALLOWED_NETS / TRUSTED_PROXIES. The TCP peer
/// address comes from the test-only `x-test-peer` header (what
/// `into_make_service_with_connect_info` provides in production).
fn app_with(dir: &std::path::Path, write: &'static str, trusted: &'static str) -> Router {
    let st = state_with(dir, |c| {
        c.write_nets = crate::access::parse_nets("W", Some(write)).unwrap();
        c.trusted_proxies = crate::access::parse_nets("T", Some(trusted)).unwrap();
    });
    app(st).layer(axum::middleware::map_request(
        |mut req: Request<Body>| async move {
            let peer = req
                .headers()
                .get("x-test-peer")
                .map(|v| v.to_str().unwrap().parse::<std::net::IpAddr>().unwrap());
            if let Some(ip) = peer {
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
                        ip, 4711,
                    )));
            }
            req
        },
    ))
}

fn from(mut r: Request<Body>, peer: &str, xff: Option<&str>) -> Request<Body> {
    r.headers_mut().insert("x-test-peer", peer.parse().unwrap());
    if let Some(x) = xff {
        r.headers_mut()
            .insert("x-forwarded-for", x.parse().unwrap());
    }
    r
}

#[tokio::test]
async fn writes_only_from_allowed_nets() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app_with_nets(tmp.path());

    // internal, directly and via the trusted proxy
    let r = send(&app, from(put("a.txt", "", b"hi"), "10.1.2.3", None)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let delete_token = r.headers()["x-delete-token"].to_str().unwrap().to_string();
    let url = body_string(r).await.trim().to_string();
    let token = url.split('/').nth(4).unwrap().to_string();
    let r = send(&app, from(put("b.txt", "", b"hi"), PROXY, Some("10.4.5.6"))).await;
    assert_eq!(r.status(), StatusCode::OK);

    // external: direct, via the proxy, forged header from an untrusted peer,
    // forged entry left of the real client, unknown peer
    for (peer, xff) in [
        (Some("203.0.113.7"), None),
        (Some(PROXY), Some("203.0.113.7")),
        (Some("203.0.113.7"), Some("10.1.2.3")),
        (Some(PROXY), Some("10.1.2.3, 203.0.113.7")),
        (None, None),
    ] {
        let mut req = put("c.txt", "", b"x");
        if let Some(p) = peer {
            req = from(req, p, xff);
        }
        let r = send(&app, req).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{peer:?} {xff:?}");
        let r = send(
            &app,
            from(
                post_multipart(multipart(&[("file", Some("a"), b"x")]), None),
                peer.unwrap_or("203.0.113.7"),
                xff,
            ),
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    // external delete is refused even with the right delete token
    let del = |peer| {
        from(
            Request::delete(format!("/api/share/{token}"))
                .header(header::HOST, APP)
                .header("x-delete-token", &delete_token)
                .body(Body::empty())
                .unwrap(),
            peer,
            None,
        )
    };
    assert_eq!(
        send(&app, del("203.0.113.7")).await.status(),
        StatusCode::FORBIDDEN
    );

    // ... but reading works from anywhere
    let r = send(
        &app,
        from(get(CONTENT, &content_path(&url)), "203.0.113.7", None),
    )
    .await;
    assert_eq!(body_string(r).await, "hi");

    assert_eq!(send(&app, del("10.1.2.3")).await.status(), StatusCode::OK);

    // the upload page tells read-only clients up front
    let page = |peer| {
        let app = app.clone();
        async move { body_string(send(&app, from(get(APP, "/"), peer, None)).await).await }
    };
    assert!(page("10.1.2.3").await.contains("\"uploadAllowed\":true"));
    assert!(
        page("203.0.113.7")
            .await
            .contains("\"uploadAllowed\":false")
    );
}

#[tokio::test]
async fn mcp_is_read_only_outside_allowed_nets() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app_with_nets(tmp.path());
    let file = json!({"files": [{"path": "a.txt", "text": "hello"}]});

    let mut inside = Mcp::new(
        &app,
        &[("x-test-peer", PROXY), ("x-forwarded-for", "10.0.0.5")],
    );
    inside.init().await;
    let created = tool_json(&inside.call("create_share", file.clone()).await);
    let share_url = created["share_url"].as_str().unwrap();

    let mut outside = Mcp::new(&app, &[("x-test-peer", "203.0.113.7")]);
    outside.init().await;
    let r = outside.call("create_share", file).await;
    let refused = r.get("error").is_some() || r["result"]["isError"] == true;
    assert!(refused && r.to_string().contains("read-only"), "{r}");
    let r = outside
        .call(
            "delete_share",
            json!({"share": share_url, "delete_token": created["delete_token"]}),
        )
        .await;
    assert!(r.to_string().contains("read-only"), "{r}");

    // read tools stay available
    let listed = tool_json(
        &outside
            .call("list_share", json!({"share": share_url}))
            .await,
    );
    assert_eq!(listed["files"][0]["path"], "a.txt");
    let r = outside.call("read_file", json!({"url": share_url})).await;
    assert_eq!(r["result"]["content"][0]["resource"]["text"], "hello");
}

#[tokio::test]
async fn ipv6_clients_and_proxies() {
    let tmp = tempfile::tempdir().unwrap();
    // dual-stack LAN (IPv4 written in mapped form), IPv6 proxy
    let app = app_with(
        tmp.path(),
        "::ffff:192.168.10.0/120, 2001:db8:abcd::/56",
        "fd00:20::2",
    );
    let status = |peer: &'static str, xff: Option<&'static str>| {
        let app = app.clone();
        async move {
            send(&app, from(put("a.txt", "", b"x"), peer, xff))
                .await
                .status()
        }
    };
    let ok = StatusCode::OK;
    let no = StatusCode::FORBIDDEN;

    // direct IPv6 peers
    assert_eq!(status("2001:db8:abcd:42::1", None).await, ok);
    assert_eq!(status("2001:db8:abce::1", None).await, no);
    // IPv4 client on a dual-stack socket (BIND=[::]:8080), and plain IPv4
    assert_eq!(status("::ffff:192.168.10.7", None).await, ok);
    assert_eq!(status("192.168.10.7", None).await, ok);
    assert_eq!(status("192.168.11.7", None).await, no);
    // via the IPv6 proxy: IPv6 and IPv4 clients, bracketed with port
    assert_eq!(status("fd00:20::2", Some("2001:db8:abcd:ff::9")).await, ok);
    assert_eq!(
        status("fd00:20::2", Some("[2001:db8:abcd::9]:51000")).await,
        ok
    );
    assert_eq!(status("fd00:20::2", Some("192.168.10.7")).await, ok);
    assert_eq!(status("fd00:20::2", Some("2001:db8:1::9")).await, no);
    // forged header from an untrusted IPv6 peer, zone id where the client is
    assert_eq!(status("2001:db8:1::9", Some("2001:db8:abcd::1")).await, no);
    assert_eq!(status("fd00:20::2", Some("fe80::1%eth0")).await, no);
}

// ------------------------------------------------------------ upload links

fn create_drop(query: &str) -> Request<Body> {
    Request::post(format!("/api/drop{query}"))
        .header(header::HOST, APP)
        .body(Body::empty())
        .unwrap()
}

/// App-host path of an absolute app URL.
fn app_path(url: &str) -> String {
    url.strip_prefix(&format!("https://{APP}"))
        .expect("app URL")
        .to_string()
}

fn drop_multipart(path: &str, body: Vec<u8>) -> Request<Body> {
    Request::post(path)
        .header(header::HOST, APP)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn upload_link_batches_are_write_once_and_anonymous() {
    let tmp = tempfile::tempdir().unwrap();
    // internal creator, external anonymous uploader, upload token set
    let st = state_with(tmp.path(), |c| {
        c.upload_token = Some("sekret".into());
        c.write_nets = crate::access::parse_nets("W", Some("10.0.0.0/8")).unwrap();
    });
    let app = app(st).layer(axum::middleware::map_request(
        |mut req: Request<Body>| async move {
            let ip = req
                .headers()
                .get("x-test-peer")
                .map(|v| v.to_str().unwrap().parse().unwrap())
                .unwrap_or("203.0.113.7".parse().unwrap());
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(ip, 1)));
            req
        },
    ));

    // creating needs what an upload needs: write network and upload token
    let r = send(&app, create_drop("")).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = send(&app, from(create_drop(""), "10.0.0.1", None)).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let mut req = from(
        create_drop("?expires=1h&keep=2h&max_size=1K&max_files=2"),
        "10.0.0.1",
        None,
    );
    req.headers_mut()
        .insert(header::AUTHORIZATION, "Bearer sekret".parse().unwrap());
    let r = send(&app, req).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let d: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(d["max_size"], 1024);
    assert_eq!(d["max_files"], 2);
    assert_eq!(d["keep_seconds"], 7200);
    let page_path = app_path(d["upload_url"].as_str().unwrap());
    assert!(page_path.starts_with("/d/"));
    let share = content_path(d["share_url"].as_str().unwrap());

    // nothing at the share yet; the page works for the external client
    assert_eq!(
        send(&app, get(CONTENT, &share)).await.status(),
        StatusCode::NOT_FOUND
    );
    let r = send(&app, get(APP, &page_path)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::REFERRER_POLICY], "no-referrer");
    assert!(
        r.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    assert!(body_string(r).await.contains("\"maxFiles\":2"));
    // the content host doesn't serve it
    assert_eq!(
        send(&app, get(CONTENT, &page_path)).await.status(),
        StatusCode::NOT_FOUND
    );

    // over the limits: refused, link stays usable
    let big = vec![b'x'; 2000];
    let r = send(
        &app,
        drop_multipart(&page_path, multipart(&[("file", Some("big"), &big)])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = send(
        &app,
        drop_multipart(
            &page_path,
            multipart(&[
                ("file", Some("a"), b"1"),
                ("file", Some("b"), b"2"),
                ("file", Some("c"), b"3"),
            ]),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = send(
        &app,
        drop_multipart(&page_path, multipart(&[("file", Some("../x"), b"1")])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(staging_dirs(tmp.path()), 0);

    // the anonymous upload; the reply doesn't reveal the share
    let r = send(
        &app,
        drop_multipart(
            &page_path,
            multipart(&[
                ("file", Some("dir/a.txt"), b"hello"),
                ("expires", None, b"30d"),
            ]),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let text = body_string(r).await;
    assert!(!text.contains(d["token"].as_str().unwrap()), "{text}");
    let done: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(done["files"][0]["path"], "dir/a.txt");
    assert_eq!(done["total"], 5);
    let closes = done["closes_at_unix"].as_u64().unwrap();
    let now = crate::store::now_secs();
    assert!(
        (now + 1790..=now + 1800).contains(&closes),
        "grace: {closes}"
    );

    // within the grace period: the page lists what's there, a second batch
    // adds to it, an uploaded name can't be replaced
    let r = send(&app, get(APP, &page_path)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let html = body_string(r).await;
    assert!(html.contains("\"used\":true") && html.contains("dir/a.txt"));
    let r = send(
        &app,
        Request::put(format!("{page_path}/dir/a.txt"))
            .header(header::HOST, APP)
            .body(Body::from("evil"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = send(
        &app,
        drop_multipart(&page_path, multipart(&[("file", Some("b"), b"2")])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let done: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(done["uploaded_files"], 2);
    // a third file is over max_files=2
    let r = send(
        &app,
        drop_multipart(&page_path, multipart(&[("file", Some("c"), b"3")])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // the creator reads the files; keep (2h), not the uploader's expires
    let r = send(&app, get(CONTENT, &format!("{share}dir/a.txt"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body_string(r).await, "hello");
    let r = send(&app, get(CONTENT, &format!("{share}b"))).await;
    assert_eq!(body_string(r).await, "2");
    let meta = tmp_meta(tmp.path(), d["token"].as_str().unwrap());
    assert!(meta.expires_at <= crate::store::now_secs() + 7200);
    // and deletes them with the drop's delete token
    let r = send(
        &app,
        from(
            Request::delete(app_path(d["delete_url"].as_str().unwrap()))
                .header(header::HOST, APP)
                .header("x-delete-token", d["delete_token"].as_str().unwrap())
                .body(Body::empty())
                .unwrap(),
            "10.0.0.1",
            None,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
}

fn tmp_meta(dir: &std::path::Path, token: &str) -> crate::store::Meta {
    serde_json::from_slice(&std::fs::read(dir.join(token).join("meta.json")).unwrap()).unwrap()
}

#[tokio::test]
async fn upload_link_put_cancel_and_bad_params() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));

    for q in [
        "?max_size=0",
        "?max_size=lots",
        "?max_files=0",
        "?max_files=x",
        "?keep=0",
    ] {
        let r = send(&app, create_drop(q)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{q}");
    }
    // limits are capped at the server's
    let r = send(
        &app,
        create_drop("?max_size=1T&max_files=999999&format=text"),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let delete_token = r.headers()["x-delete-token"].to_str().unwrap().to_string();
    let share = content_path(r.headers()["x-share-url"].to_str().unwrap());
    let page_path = app_path(body_string(r).await.trim());
    let token = page_path.strip_prefix("/d/").unwrap().to_string();
    let info = tmp_drop(tmp.path(), &token);
    assert_eq!(info["max_size"], 1 << 20);
    assert_eq!(info["max_files"], 100);

    // raw PUT
    let r = send(
        &app,
        Request::put(format!("{page_path}/report.pdf"))
            .header(header::HOST, APP)
            .body(Body::from("pdf"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        body_string(send(&app, get(CONTENT, &format!("{share}report.pdf"))).await).await,
        "pdf"
    );
    // an uploaded name with `</script>` stays inert in the upload page
    let r = send(
        &app,
        Request::put(format!("{page_path}/x%3C%2Fscript%3E%3Cb%3E.txt"))
            .header(header::HOST, APP)
            .body(Body::from("x"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let html = body_string(send(&app, get(APP, &page_path)).await).await;
    assert!(html.contains("x\\u003c/script>\\u003cb>.txt"), "{html}");
    assert_eq!(html.matches("</script>").count(), 1);
    // closing a used link: no more uploads, files stay
    let cancel = |path: String, tok: &str| {
        Request::delete(path)
            .header(header::HOST, APP)
            .header("x-delete-token", tok)
            .body(Body::empty())
            .unwrap()
    };
    let r = send(&app, cancel(format!("/api/drop/{token}"), &delete_token)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = send(
        &app,
        Request::put(format!("{page_path}/more.pdf"))
            .header(header::HOST, APP)
            .body(Body::from("x"))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        send(&app, get(CONTENT, &format!("{share}report.pdf")))
            .await
            .status(),
        StatusCode::OK
    );

    let r = send(&app, create_drop("")).await;
    let d: Value = serde_json::from_str(&body_string(r).await).unwrap();
    let cancel_path = app_path(d["cancel_url"].as_str().unwrap());
    let r = send(&app, cancel(cancel_path.clone(), "wrong")).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = send(
        &app,
        cancel(cancel_path, d["delete_token"].as_str().unwrap()),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = send(&app, get(APP, &app_path(d["upload_url"].as_str().unwrap()))).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // garbage tokens
    assert_eq!(
        send(&app, get(APP, "/d/..%2f..%2fetc")).await.status(),
        StatusCode::NOT_FOUND
    );
}

fn tmp_drop(dir: &std::path::Path, token: &str) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join(format!(".drop-{token}.json"))).unwrap())
        .unwrap()
}

#[tokio::test]
async fn mcp_create_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let mut m = Mcp::new(&app, &[]);
    m.init().await;
    let d = tool_json(
        &m.call("create_drop", json!({"expires": "2h", "max_files": 3}))
            .await,
    );
    assert_eq!(d["max_files"], 3);
    let page_path = app_path(d["upload_url"].as_str().unwrap());
    let r = send(
        &app,
        drop_multipart(&page_path, multipart(&[("file", Some("x.txt"), b"hey")])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let r = m
        .call("read_file", json!({"url": d["share_url"], "path": "x.txt"}))
        .await;
    assert_eq!(r["result"]["content"][0]["resource"]["text"], "hey");
    let r = m.call("create_drop", json!({"max_size": "nope"})).await;
    assert!(
        r["result"]["isError"] == true || r.get("error").is_some(),
        "{r}"
    );
}

// ------------------------------------------------------------ descriptions

#[tokio::test]
async fn descriptions_on_every_upload_path() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    let app = app(st.clone());
    let desc_of = |r: &Value| {
        let token = r["token"].as_str().unwrap();
        st.store.load(token).unwrap().description
    };

    // multipart field (wins over the query), cleaned to one line
    let body = multipart(&[
        ("description", None, "  Q3 report\n draft \u{7} ".as_bytes()),
        ("file", Some("index.html"), b"<p>hi"),
    ]);
    let mut r = post_multipart(body, None);
    *r.uri_mut() = "/api/upload?description=from-query".parse().unwrap();
    let r = send(&app, r).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let j: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(j["description"], "Q3 report draft");
    assert_eq!(desc_of(&j).as_deref(), Some("Q3 report draft"));

    // PUT: query, else the X-Description header (UTF-8); none at all
    let r = send(
        &app,
        put(
            "a.txt",
            "?format=json&description=Rechnung%20M%C3%A4rz",
            b"x",
        ),
    )
    .await;
    let j: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(desc_of(&j).as_deref(), Some("Rechnung März"));
    let mut r = put("b.txt", "?format=json", b"x");
    r.headers_mut().insert(
        "x-description",
        axum::http::HeaderValue::from_bytes("Grüße".as_bytes()).unwrap(),
    );
    let j: Value = serde_json::from_str(&body_string(send(&app, r).await).await).unwrap();
    assert_eq!(desc_of(&j).as_deref(), Some("Grüße"));
    let j: Value = serde_json::from_str(
        &body_string(send(&app, put("c.txt", "?format=json&description=%20", b"x")).await).await,
    )
    .unwrap();
    assert!(j.get("description").is_none());
    assert_eq!(desc_of(&j), None);

    // capped at 200 characters
    let long = "x".repeat(300);
    let j: Value = serde_json::from_str(
        &body_string(
            send(
                &app,
                put("d.txt", &format!("?format=json&description={long}"), b"x"),
            )
            .await,
        )
        .await,
    )
    .unwrap();
    assert_eq!(desc_of(&j).unwrap().chars().count(), 200);

    // an upload link passes its description on to the share it fills
    let r = send(&app, create_drop("?description=Tax%20documents")).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let d: Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(d["description"], "Tax documents");
    let path = app_path(d["upload_url"].as_str().unwrap());
    let r = send(
        &app,
        drop_multipart(&path, multipart(&[("file", Some("t.pdf"), b"PDF")])),
    )
    .await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(desc_of(&d).as_deref(), Some("Tax documents"));
}

#[tokio::test]
async fn single_host_without_sandbox_needs_mcp_key() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = state_with(tmp.path(), |_| {}).cfg.clone();
    cfg.content_url = cfg.public_url.clone();
    cfg.content_host = cfg.public_host.clone();
    cfg.content_sandbox = false;
    assert!(cfg.check().is_err());
    cfg.mcp_api_key = Some("k".repeat(32));
    assert!(cfg.check().is_ok());
}

/// Upload into a link (`/d/...`) and return the status.
async fn drop_files(app: &Router, page: &str, files: &[(&str, &[u8])]) -> StatusCode {
    let parts: Vec<(&str, Option<&str>, &[u8])> =
        files.iter().map(|(n, d)| ("file", Some(*n), *d)).collect();
    send(app, drop_multipart(page, multipart(&parts)))
        .await
        .status()
}

#[tokio::test]
async fn failed_link_batch_leaves_nothing_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let r = send(&app, create_drop("?max_files=10")).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let d: Value = serde_json::from_str(&body_string(r).await).unwrap();
    let page = app_path(d["upload_url"].as_str().unwrap());
    let token = d["token"].as_str().unwrap().to_string();
    let files = tmp.path().join(&token).join("files");

    assert!(
        drop_files(&app, &page, &[("zz", b"1"), ("dir/f", b"2")])
            .await
            .is_success()
    );
    // a folder where a file is, a file where a folder is: refused as a
    // whole, nothing of the batch stays
    for clash in ["zz/x", "dir"] {
        let s = drop_files(&app, &page, &[("aaa", b"big"), (clash, b"3")]).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{clash}");
        assert!(!files.join("aaa").exists(), "{clash}");
    }
    assert_eq!(tmp_meta(tmp.path(), &token).files.len(), 2);
    assert_eq!(staging_dirs(tmp.path()), 0);
    // the link still works
    assert!(drop_files(&app, &page, &[("b/c", b"4")]).await.is_success());
    assert_eq!(tmp_meta(tmp.path(), &token).files.len(), 3);
}

#[tokio::test]
async fn link_closes_after_running_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let st = state_with(tmp.path(), |_| {});
    let app = app(st.clone());
    let r = send(&app, create_drop("")).await;
    let d: Value = serde_json::from_str(&body_string(r).await).unwrap();
    let upload_token = app_path(d["upload_url"].as_str().unwrap())
        .trim_start_matches("/d/")
        .to_string();
    // an upload is running (holds the claim) while the owner closes the link
    let claim = st.store.claim_drop(&upload_token).unwrap();
    let close = Request::delete(format!("/api/drop/{upload_token}"))
        .header(header::HOST, APP)
        .header("x-delete-token", d["delete_token"].as_str().unwrap())
        .body(Body::empty())
        .unwrap();
    assert!(send(&app, close).await.status().is_success());
    // the upload ends: the link is closed now, not given back
    st.store.release_drop(claim);
    assert!(st.store.drop_info(&upload_token).is_none());
    assert_eq!(
        send(&app, get(APP, &format!("/d/{upload_token}")))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    st.store.sweep();
    let left: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".drop"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[tokio::test]
async fn writes_from_foreign_pages_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let upload = |origin: Option<&'static str>| {
        let mut r = post_multipart(multipart(&[("file", Some("a.txt"), b"x")]), None);
        if let Some(o) = origin {
            r.headers_mut().insert(header::ORIGIN, o.parse().unwrap());
        }
        r
    };
    for bad in [
        "https://evil.example",
        "null",
        &*format!("https://{CONTENT}").leak(),
    ] {
        let r = send(&app, upload(Some(bad))).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{bad}");
    }
    let mut drop = create_drop("");
    drop.headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    assert_eq!(send(&app, drop).await.status(), StatusCode::FORBIDDEN);
    // the app's own page, and scripts without Origin
    let own: &'static str = format!("https://{APP}").leak();
    assert!(send(&app, upload(Some(own))).await.status().is_success());
    assert!(send(&app, upload(None)).await.status().is_success());
}

#[tokio::test]
async fn unknown_hosts_get_404() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.mcp_allowed_hosts = vec!["fileshare".into()]
    }));
    for bad in ["evil.example", "app.example.evil", "192.0.2.1", ""] {
        assert_eq!(
            send(&app, get(bad, "/")).await.status(),
            StatusCode::NOT_FOUND,
            "{bad}"
        );
    }
    assert_eq!(
        send(&app, get("evil.example", "/healthz")).await.status(),
        StatusCode::OK
    );
    for good in [
        APP,
        "localhost:8080",
        "127.0.0.1",
        "[::1]:8080",
        "fileshare:8080",
    ] {
        assert_eq!(
            send(&app, get(good, "/")).await.status(),
            StatusCode::OK,
            "{good}"
        );
    }
}

#[tokio::test]
async fn security_headers_on_app_responses() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |_| {}));
    let r = send(&app, get(APP, "/")).await;
    let csp = r.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    // error texts echo input: never sniffed as HTML
    let r = send(&app, put("..%2Fx", "", b"x")).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

#[tokio::test]
async fn uploads_have_a_total_time_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app(state_with(tmp.path(), |c| {
        c.upload_idle_timeout = Duration::from_secs(5);
        c.upload_max_duration = Duration::from_millis(300);
    }));
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(1);
    // a trickle: never idle long enough for the idle timeout
    let feeder = tokio::spawn(async move {
        while tx.send(Ok("x".into())).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let body = Body::from_stream(tokio_stream_from(rx));
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        send(&app, put("slow.bin", "", b"").map_body(body)),
    )
    .await
    .expect("upload must not run on");
    feeder.abort();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("took longer than"));
    assert_eq!(staging_dirs(tmp.path()), 0);
}

#[tokio::test]
async fn mcp_read_only_bodies_are_capped_and_sessions_bound() {
    let tmp = tempfile::tempdir().unwrap();
    let app = app_with_nets(tmp.path());
    let mut outside = Mcp::new(&app, &[("x-test-peer", "203.0.113.7")]);
    outside.init().await;
    let big = json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
        "params": {"name": "create_share",
                   "arguments": {"files": [{"path": "a.txt", "text": "x".repeat(100_000)}]}}});
    let r = outside.raw(&big, None).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body_string(r).await.contains("read-only"));

    // a session id only works with the credential that opened it
    let mut keyed = Mcp::new(
        &app,
        &[
            ("x-test-peer", "203.0.113.7"),
            ("authorization", "Bearer something"),
        ],
    );
    keyed.init().await;
    let mut thief = Mcp::new(&app, &[("x-test-peer", "203.0.113.7")]);
    thief.session = keyed.session.clone();
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    assert_eq!(thief.raw(&list, None).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(keyed.raw(&list, None).await.status(), StatusCode::OK);
}
