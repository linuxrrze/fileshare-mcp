# fileshare-mcp

Anonymous, temporary file sharing behind unguessable URLs. It's a single
static Rust binary with an upload page, a curl-friendly HTTP API and an MCP
endpoint for agents. Image: `ghcr.io/linuxrrze/fileshare-mcp`, built by
[`.github/workflows/build.yml`](.github/workflows/build.yml).

- **Anonymous upload** (optionally gated by `UPLOAD_TOKEN`).
- **Unguessable links.** Each share gets a 128-bit random token,
  `https://share-content.example.de/s/<26 chars>/`. Shares are never listed
  anywhere, so the token is the only way in.
- **Expiry.** Each upload asks for a lifetime (`30m` … `MAX_EXPIRY`). Expired
  shares return 404 right away and are deleted by a sweeper every
  `SWEEP_INTERVAL`.
- **HTML renders in the browser, and relative links work.** Upload a folder
  or a `.zip` with `index.html` + `img/logo.png`, and the share URL opens the
  page with its images. A single top-level folder in the zip is stripped.
- **MCP** (`/mcp`, streamable HTTP): `create_share`, `prepare_upload`,
  `list_share`, `read_file`, `delete_share`, `create_drop`,
  `list_my_shares`.

Why not an existing tool: MicroBin's IDs come from a counter (guessable),
PsiTransfer always sends files as downloads, Firefox-Send forks are
download-only, and Gokapi, PicoShare and Zipline need a login to upload.

## Two hostnames

| Variable | Serves | Example |
| --- | --- | --- |
| `PUBLIC_URL` | upload page `/`, `/api/*`, `/mcp` | `https://share.example.de` |
| `CONTENT_URL` | only `/s/<token>/…` (the shared files) | `https://share-content.example.de` |

Anyone can upload HTML and JavaScript, and it runs in the visitor's browser.
On a separate origin it can't reach the upload page or `/mcp`. `/mcp` also
rejects any browser request whose `Origin` isn't `PUBLIC_URL`. The binary
routes on the `Host` header:

- `/s/…` on the app host redirects (308) to the content host.
- Everything except `/s/…` and `/healthz` returns 404 on the content host.

If both variables are set to the same URL, it runs in single-host mode and
logs a warning at startup. That's fine on a LAN, but not for a public
deployment.

Every shared file is also sent with `Content-Security-Policy: sandbox …`
(without `allow-same-origin`), so each page runs in its own opaque origin.
Scripts still work, but a malicious share can't:

- read another share's localStorage or IndexedDB
- set cookies for sibling hosts
- make requests that count as same-site to your other apps

Pages that rely on localStorage or cookies break under the sandbox. Set
`CONTENT_SANDBOX=false` only if you need them and trust the uploaders.
Because of the sandbox, the shared files also carry
`Access-Control-Allow-Origin: *`, so a page's own module scripts, `fetch()`es
and fonts load. Anyone who can send those requests already has the URL.

Ideally put `CONTENT_URL` on its own registrable domain, not a subdomain of
your homelab domain. With the sandbox on this matters much less.

## How it fits together

```mermaid
flowchart LR
    subgraph clients["Who connects"]
        direction TB
        user["Logged-in user<br/>(browser)"]
        anon["Anonymous uploader<br/>(browser, curl)"]
        script["Script / CI"]
        agent["MCP client / agent"]
        recip["Upload-link recipient"]
        viewer["Anyone with a share link"]
    end

    subgraph app["App host: PUBLIC_URL"]
        direction TB
        pages["/ and /me<br/>pages"]
        api["/api/upload, /api/drop<br/>/api/share, /api/me/*"]
        drop["/d/#lt;token#gt;<br/>upload link page"]
        mcp["/mcp"]
        auth["/auth/login<br/>/auth/callback"]
    end

    content["Content host: CONTENT_URL<br/>/s/#lt;token#gt;/… read only, sandboxed"]
    idp[("OIDC provider<br/>(optional)")]
    data[("DATA_DIR<br/>shares, upload links,<br/>users, sessions, tokens")]

    user -- "session cookie<br/>writes need the app's Origin" --> pages
    user -- "session cookie" --> api
    user -. "1 login redirect" .-> idp
    idp -. "2 code + state" .-> auth
    auth -- "3 code exchange, keys,<br/>userinfo (server to server)" --> idp
    anon -- "no credentials<br/>WRITE_ALLOWED_NETS, UPLOAD_TOKEN" --> api
    script -- "Bearer fsp_… (PAT)<br/>or UPLOAD_TOKEN" --> api
    agent -- "Bearer fsp_… (PAT)<br/>or MCP_API_KEY" --> mcp
    recip -- "token in the link,<br/>no login" --> drop
    viewer -- "token in the link" --> content
    app --> data
    content --> data
```

**Access methods:**

| Method | Credential | Where | Allows |
| --- | --- | --- | --- |
| Share link | the 26-character token in the URL | content host, `/s/<token>/…` | reading that share until it expires |
| Upload link | the token in the URL | `/d/<token>` | uploading into that one link while it's open (see "Upload links") |
| Delete token | `X-Delete-Token` (returned on upload) | `DELETE /api/share/<token>` | deleting that share |
| Personal access token | `Authorization: Bearer fsp_…` | `/api/*`, `/mcp` | what its user may do (upload role, own shares); not token management |
| Browser login | session cookie, after OIDC login | `/`, `/me`, `/api/*` | upload (`OIDC_UPLOAD_GROUPS`), list and delete own shares, manage tokens; admins: everyone's shares |
| `MCP_API_KEY` | `Authorization: Bearer …` or `X-API-Key` | `/mcp` | the MCP tools without a user: shares it creates have no owner |
| Anonymous | none; `UPLOAD_TOKEN` if set | `/`, `/api/upload`, `/api/drop` | uploading from `WRITE_ALLOWED_NETS`; off with `REQUIRE_LOGIN` |

Credentials don't cross over: `/mcp` ignores the session cookie, the
content host never receives it (`__Host-` cookie on the app host), and an
access token can't create or revoke tokens. The OIDC provider is only
needed for browser logins. Tokens, share links and upload links work while
it's down.

## Usage

### Web
Open `PUBLIC_URL`, drop files or a folder, choose how long the link lasts,
then copy the link. The page can also delete the share again. To collect
files from someone else, use **Request files** (see [Upload links](#upload-links-receiving-files)).

<p align="center">
  <img src="docs/screenshots/upload.png" width="480" alt="Upload page after an upload: description field, expiry, share link with copy and delete buttons, and the Request files card below">
  <img src="docs/screenshots/request-files.png" width="380" alt="Request files card: an upload link to send to someone and the private link to the files they upload">
</p>

### curl
```sh
# one file -> prints the URL (delete token in the X-Delete-Token response header)
curl -T report.pdf https://share.example.de/api/upload/report.pdf
curl -T report.pdf "https://share.example.de/api/upload/report.pdf?expires=7d"
# with a description (shown on /me instead of the file name)
curl -T report.pdf --url-query "description=Q3 report draft" https://share.example.de/api/upload/report.pdf

# multipart, several files / relative paths, JSON reply
curl -F file=@index.html -F "file=@logo.png;filename=img/logo.png" -F expires=24h \
     -F "description=Landing page draft" \
     https://share.example.de/api/upload

# a whole HTML site: zip it, upload, open the printed share URL
(cd site && zip -r ../site.zip .) && curl -T site.zip https://share.example.de/api/upload/site.zip

# download / delete
curl -O https://share-content.example.de/s/<token>/report.pdf
curl -X DELETE -H "X-Delete-Token: <delete token>" https://share.example.de/api/share/<token>
```

| Endpoint | Notes |
| --- | --- |
| `POST /api/upload` | multipart. `file` (repeatable; the filename may contain `dir/x.png`), `expires`, `unpack`, `description`. Replies with JSON (`url`, `share_url`, `token`, `expires_at`, `delete_url`, `delete_token`, `files`); `?format=text` gives just the URL. |
| `PUT /api/upload/<name>` | Raw body. `?expires=` or `X-Expires:` header; `?description=` or `X-Description:` header (UTF-8). Replies with the URL; `?format=json` gives the JSON. |
| `DELETE /api/share/<token>` | Header `X-Delete-Token`. |
| `POST /api/drop` | Creates an upload link. Query: `expires`, `keep`, `max_size`, `max_files`, `description` (passed on to the share it fills). Replies with JSON (`upload_url`, `upload_expires_at`, `share_url`, `token`, `keep_seconds`, `grace_seconds`, `max_size`, `max_files`, `cancel_url`, `delete_url`, `delete_token`). `?format=text` gives just the upload URL, plus `X-Share-URL` and `X-Delete-Token` headers. |
| `DELETE /api/drop/<upload token>` | Closes the link; files already uploaded stay. Header `X-Delete-Token`. |
| `GET /d/<upload token>` | Upload page for the recipient. |
| `POST /d/<upload token>` / `PUT /d/<upload token>/<name>` | Anonymous upload: multipart `file` (repeatable), or a raw body. Replies with what was received and `closes_at`. |
| `GET /s/<token>/[path]` | Served inline, with the content type from the extension. `index.html` is served for directory URLs. Only the share root lists its files when it has no `index.html`; a subdirectory without one returns 404 ("not found (or expired)", the same answer as for an unknown or expired share). `?download=1` forces a download. |
| `GET /healthz` | Liveness. |

**Descriptions** name a share in your list on `/me` (otherwise the file
name is shown, which says little for `index.html`). They are optional, kept
to one line of at most 200 characters, and can be changed later on `/me` or
with `PATCH /api/me/shares/<token>`. Anyone who has the share link can read
the description too (MCP `list_share`); the recipient of an upload link
doesn't see it.

### Upload links (receiving files)
To get files *from* someone, create an upload link and send it to them. On
the web page, use **Request files**. They open the link in a browser, or
use curl, and upload without any token. The files appear at a share URL
that only you got.

```sh
# create (same checks as an upload: UPLOAD_TOKEN, WRITE_ALLOWED_NETS)
curl -X POST "https://share.example.de/api/drop?expires=3d&keep=7d&max_size=500M&max_files=20"
# -> {"upload_url": ".../d/<upload token>", "share_url": ".../s/<token>/", "delete_token": ...}

# the recipient: browser at upload_url (files and folders), or
curl -F file=@a.pdf -F file=@b.pdf https://share.example.de/d/<upload token>
curl -T report.pdf https://share.example.de/d/<upload token>/report.pdf

# close the link early (files already uploaded stay)
curl -X DELETE -H "X-Delete-Token: <delete token>" https://share.example.de/api/drop/<upload token>
```

- **Lifetime:** an unused link works until `expires`. The first upload
  starts a grace period (`DROP_GRACE`, default 30 minutes). Until it ends the
  recipient can add more files in further uploads, even past `expires`. Then
  the link closes for good. The clock starts at the first *upload*, not the
  first page view, so link previews and mail scanners that open the URL
  don't use up the time.
- **Write-once files:** one upload can carry many files. A file name that was
  already uploaded can't be replaced or deleted through the link.
  `max_size` and `max_files` count across all uploads. Both default to, and
  are capped at, `MAX_UPLOAD_SIZE` and `MAX_FILES`. Zips are stored as
  uploaded, not unpacked.
- **One upload at a time:** an upload claims the link atomically. A second
  upload running at the same time gets `409`, and an upload to a closed link
  gets `404`. A *failed* upload (too large, interrupted, bad or duplicate
  file name) changes nothing.
- **Keeping:** the share lives for `keep` after the latest upload. `expires`
  and `keep` default to `DEFAULT_EXPIRY` and are capped at `MAX_EXPIRY`.
- **Anonymous:** `/d/...` needs neither `UPLOAD_TOKEN` nor
  `WRITE_ALLOWED_NETS`, because the 128-bit link is the credential. That is
  the point: an internal user can collect files from an external one. The
  recipient sees the files uploaded through the link so far, but never the
  share URL.
- The share uses the link's `delete_token`. `DELETE /api/share/<token>`
  removes the files, and that closes the link as well.

`unpack` defaults to true when the upload is exactly one `.zip`. Pass
`unpack=0` to share the zip itself. Zip extraction:

- rejects `..` and absolute paths
- skips symlinks
- caps the entry count before the archive is parsed (at most 2 × `MAX_FILES`
  central-directory entries, so directory entries fit too)
- counts the *unpacked* size against `MAX_UPLOAD_SIZE`, so zip bombs stop at the limit

Every shared file is sent with `X-Content-Type-Options: nosniff`,
`X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. The last one
stops the secret URL from leaking to third-party assets that an uploaded
page loads.

### Claude Code: MCP
```sh
claude mcp add --transport http fileshare https://share.example.de/mcp \
  --header "Authorization: Bearer <MCP_API_KEY>"     # omit if MCP_API_KEY is empty
# from a container on agent-env's network (MCP_ALLOWED_HOSTS=fileshare):
claude mcp add --transport http fileshare http://fileshare:8080/mcp
```
| Tool | Does |
| --- | --- |
| `create_share {files:[{path, text \| base64}], expires?, description?}` | Creates a share and returns `url`, `share_url`, `delete_token` and `expires_at`. The link is temporary: it stops working at `expires_at` (default `DEFAULT_EXPIRY`, at most `MAX_EXPIRY`). |
| `list_share {share}` | Lists the files (path, size, mime, URL) and the expiry. |
| `read_file {url, path?}` | Returns text as text, images as image content, and anything else as a base64 resource. Capped by `MCP_MAX_READ`. |
| `delete_share {share, delete_token}` | Deletes the share immediately. |
| `prepare_upload {expires?, description?}` | For files on disk: returns an upload URL and the curl commands to run (`curl -T <file> <upload_url>/`). The bytes never pass through the model, the shell needs no credentials, and the share belongs to the connection's user. The first file must arrive within 15 minutes; more can follow for `DROP_GRACE`. |
| `create_drop {expires?, keep?, max_size?, max_files?, description?}` | Creates an anonymous upload link (see [Upload links](#upload-links-receiving-files)). Returns `upload_url` to hand out, plus `share_url` and `delete_token` to keep. |
| `list_my_shares {sort?, order?}` | With a personal access token: your shares and open upload links (URL, expiry, size, files). |

MCP shares are temporary like every other share, never permanent download
links: after `expires_at` the URL returns 404 and the files are deleted. The
server's MCP instructions say so ("Temporary file sharing … returns an
unguessable URL that expires"). When an agent hands a link on, it should
mention the expiry.

Everything sent through `create_share` passes through the model's context.
For big or binary files on disk the server's MCP instructions point agents
to `prepare_upload`: the agent gets a short-lived upload URL and sends the
bytes with curl. With a personal access token on the connection, the share
belongs to you and shows up on `/me`. A direct
`curl -T <file> …/api/upload/<name>` from the agent's shell carries no
credentials, so on an allowed network it creates an *anonymous* share that
isn't in your list. If your `~/.claude/CLAUDE.md` tells agents to do that,
replace it, e.g.:

```markdown
## Sharing files
Share files with the `fileshare` MCP tools: small text/HTML with `create_share`,
files on disk with `prepare_upload` (run the curl command it returns). Tell me
the share URL and when it expires.
```

If `UPLOAD_TOKEN` is set and `MCP_API_KEY` isn't, `create_share` and `create_drop` refuse to
work, so an open `/mcp` can't get around the protected upload API.

### Internal read/write, external read-only

Set `WRITE_ALLOWED_NETS` (comma-separated CIDRs or addresses) to allow
uploads and deletes only from those networks. Everyone else gets read-only
access:

- `POST`/`PUT`/`DELETE` on `/api/*` get `403`.
- The upload page shows a notice in place of the form.
- On `/mcp`, `create_share` and `delete_share` are refused, while
  `list_share` and `read_file` keep working.
- Share links (`/s/...`) work for everyone.

If `WRITE_ALLOWED_NETS` is empty (the default), everyone may write.

**Behind a reverse proxy**, fileshare only sees the proxy's address. Set
`TRUSTED_PROXIES` to the address(es) the proxy connects *from*. fileshare
then reads `X-Forwarded-For` from those peers only (from any other peer the
header is ignored, because a client could forge it). It reads the header
right to left and takes the first entry that is not itself a trusted proxy,
so entries a client forged further left don't count. If an entry can't be
parsed where the client should be, the client counts as unknown and is
read-only. A trusted peer that sends no `X-Forwarded-For` is treated as the
client itself, e.g. an agent container calling `http://fileshare:8080/mcp`
on the proxy's network.

To find the proxy address, upload once with `TRUSTED_PROXIES` unset: the
`share created` log line has a `client=` field, and behind a proxy that is
the proxy. Typical values are Traefik's container IP on the shared Docker
network, or the bridge gateway (e.g. `172.17.0.1`) when the proxy reaches a
published port. Traefik and nginx (`proxy_set_header X-Forwarded-For
$proxy_add_x_forwarded_for;`) both send the header.

Example: LAN and VPN may write, Traefik has the fixed address 172.30.0.2,
and agent containers on agent-env's network (172.31.0.0/24) may write too:

```sh
WRITE_ALLOWED_NETS=192.168.10.0/24,10.8.0.0/24,172.31.0.0/24
TRUSTED_PROXIES=172.30.0.2
```

**Never put the proxy's own network, or its gateway, into
`WRITE_ALLOWED_NETS`.** If the proxy's address changes, or Docker relays
clients through the gateway, fileshare sees every visitor as coming from
that network and lets them write. See "Traefik: client addresses" below.

Both lists take IPv4 and IPv6. IPv4 clients on a dual-stack socket
(`::ffff:a.b.c.d`) match plain IPv4 networks. On a dual-stack LAN, internal
clients often reach the public hostname over IPv6 from their global
address, so list the LAN's IPv6 prefix too. If the ISP changes that prefix,
use split DNS instead: internally, answer with only the internal IPv4
address, or with a ULA (`fd…`) address, and list that.

Avoid listing a whole network in `TRUSTED_PROXIES` when other containers on
it can reach fileshare directly: any of them could then claim to be an
internal client in `X-Forwarded-For`.

`UPLOAD_TOKEN` and `MCP_API_KEY` still apply on top of the network check.

Upload links are the exception: `/d/<upload token>` accepts its one upload
from any client. Only *creating* a link is restricted.

### Limits against abuse

Uploads are anonymous by default, so every upload path is bounded:

- **Size:** file bytes count against `MAX_UPLOAD_SIZE` as they stream in,
  with zips counted unpacked.
- **Multipart:** text fields such as `expires` and `unpack`, and any unknown
  fields, are capped at 1 KiB. One part's header block is capped at 16 KiB.
  The number of parts is capped at `MAX_FILES` + 16.
- **File count and depth:** a share can hold at most `MAX_FILES` files on any
  upload path, and a path at most 32 directories deep.
- **Stalled uploads:** an upload that sends nothing for `UPLOAD_IDLE_TIMEOUT`
  is aborted and its staging directory removed.
- **Concurrency:** at most `MAX_CONCURRENT_UPLOADS` uploads run at once. The
  rest get `503` with `Retry-After`.
- **Upload links:** the same bounds apply, with the link's own `max_size`
  and `max_files` counted across all of its uploads. A link accepts uploads
  only until `DROP_GRACE` after its first one. A closed link is swept. A
  claim left by a crashed process is swept after 24 hours.

There is **no global disk quota and no per-client rate limit**. A public,
anonymous instance can be filled up with repeated uploads that last up to
`MAX_EXPIRY`. For anything reachable from the internet, either set
`UPLOAD_TOKEN` or `WRITE_ALLOWED_NETS`, or rate-limit `/api/upload` and `/mcp` at the proxy, and keep
`/data` on a filesystem whose filling up doesn't hurt other services.

## Users and login (OIDC)

Optional. With `OIDC_ISSUER` set, people log in through your identity
provider (Keycloak, Entra ID, Authentik, Dex, Google …). Then:

- **Ownership:** shares and upload links created by a logged-in user belong
  to them. That includes the share an upload link's recipient fills.
- **My shares** (`/me`, linked from the main page): a sortable, filterable
  list of your shares and open upload links. It shows the description (or,
  without one, the file name), file count, size, creation date, end of life
  (expiry), the link with copy and open buttons, and whether an upload link
  is still receiving. "edit" changes a share's description. Delete single
  items, a selection, or everything of yours. Admins can switch to all
  users' shares, including anonymous ones, and clean those up too.
- **Personal access tokens** for scripts and agents, created and revoked on
  `/me`. Send one as `Authorization: Bearer fsp_…` on the upload API, upload
  links, `/api/me/*` and `/mcp`. What it creates belongs to you. A token is
  shown once, stored only as a hash, has a lifetime (at most
  `PAT_MAX_EXPIRY`), and can't create or revoke tokens itself.

<p align="center">
  <img src="docs/screenshots/my-shares.png" width="760" alt="The /me page: sortable list of shares and upload links with descriptions, expiry, links and delete buttons, and the personal access tokens section with a newly created token">
</p>

```sh
curl -H "Authorization: Bearer fsp_…" -T report.pdf https://share.example.de/api/upload/report.pdf
curl -H "Authorization: Bearer fsp_…" "https://share.example.de/api/me/shares?sort=expires"
curl -H "Authorization: Bearer fsp_…" -X PATCH -H "Content-Type: application/json" \
     -d '{"description": "Website v2"}' https://share.example.de/api/me/shares/<token>
claude mcp add --transport http fileshare https://share.example.de/mcp --header "Authorization: Bearer fsp_…"
```

**Identity provider setup:** create a confidential OIDC client with the
redirect URI `<PUBLIC_URL>/auth/callback`. The login uses the authorization
code flow with PKCE:

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as fileshare (PUBLIC_URL)
    participant P as OIDC provider
    B->>F: GET /auth/login?next=/me
    F-->>B: 302 to the provider + signed __Host-fs_login cookie<br/>(state, PKCE verifier, nonce, next, valid 10 min)
    B->>P: authorize (state, PKCE challenge, nonce)
    P-->>B: login page, then 302 to /auth/callback (code, state)
    B->>F: GET /auth/callback + login cookie
    Note over F: cookie signature, age and state must match
    F->>P: token request (code, PKCE verifier, client secret)
    P-->>F: ID token (+ access token)
    Note over F: verify ID token: signature, issuer,<br/>audience, expiry, nonce
    opt groups claim not in the ID token
        F->>P: userinfo (access token), sub must match
    end
    Note over F: group policy: may log in? upload? admin?
    F-->>B: 303 to next + __Host-fs_session cookie<br/>(new session, old one of this browser ends)
```

 Set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and
`OIDC_CLIENT_SECRET`. `PUBLIC_URL` and `OIDC_ISSUER` must be https (plain
http only on `localhost`/loopback, for testing): fileshare refuses to start
otherwise. If the provider uses an internal CA, set
`OIDC_CA_FILE` to its PEM file.

**Groups:** `OIDC_GROUPS_CLAIM` names the claim that carries a user's
groups. The default is `groups`; dots descend into objects, e.g.
`realm_access.roles` for Keycloak realm roles. The claim is read from the
ID token, or from the userinfo endpoint if the token doesn't have it. Some
providers only send it when asked, so add the scope to `OIDC_SCOPES`
(e.g. `profile email groups`). Group names are compared exactly. Entra ID
sends group object IDs.

| Setting | Empty means | Otherwise |
| --- | --- | --- |
| `OIDC_ALLOWED_GROUPS` | anyone the provider authenticates may log in | only members of these groups (or of the upload/admin groups) may log in |
| `OIDC_UPLOAD_GROUPS` | every logged-in user may upload | only members may upload and create upload links; others can still log in, see and clean up their old shares |
| `OIDC_ADMIN_GROUPS` | nobody is admin | members may list and delete everyone's shares (`/me` → "all users", `?all=1`) |

**How it combines with the other access settings:**

- A logged-in user who may upload can do so **from any network**, without
  `UPLOAD_TOKEN`: logging in is how people outside `WRITE_ALLOWED_NETS` get
  write access. Everyone else is handled as before (`WRITE_ALLOWED_NETS`,
  `UPLOAD_TOKEN`).
- `REQUIRE_LOGIN=true` turns anonymous uploads off: only logged-in users
  and their tokens may upload or create upload links. Shares stay readable
  by link for everyone, and upload links stay anonymous for their
  recipients. With `MCP_API_KEY`, `/mcp` still connects, but only a
  personal access token may create shares there.
- Groups are taken at login. A token acts with its user's groups from their
  latest login. When a login is refused because the user lost their groups,
  their sessions end and their tokens stop working. A user removed from the
  provider entirely keeps working tokens until those expire, so keep
  `PAT_MAX_EXPIRY` moderate.

**Security model:**

- Sessions are stored on the server (`DATA_DIR/.users/sessions`, named by
  the hash of the cookie value) and end after `SESSION_TTL`, on logout, or
  when the same browser logs in again. The `HttpOnly`, `SameSite=Lax`,
  `Secure` cookie is `__Host-` prefixed, so it is never sent to the content
  host, and a page there can't plant one with `Domain=`.
- Login CSRF: the OAuth `state`, PKCE verifier and nonce travel in a
  `__Host-` login cookie, HMAC-signed with a per-process key and valid for
  10 minutes. The callback's `state` must match it. Nothing is kept on the
  server per started login, so a flood of login starts can't lock others
  out. A restart only cancels logins in progress.
- The ID token is verified (signature, issuer, audience, expiry, nonce).
  Signing keys are refetched when verification fails (key rotation).
  Requests to the provider follow no redirects and, for an https issuer,
  never use plain http.
- If the groups come from userinfo and that request fails, the login fails
  (502). It doesn't count as "no groups", so an outage can't revoke anyone.
- Error pages show only the provider's error code, never text from the
  callback URL. The main page and `/me` can't be framed by other sites,
  and they aren't cached.
- Cookie-authenticated requests that change something must carry the app's
  own `Origin`. The content host is usually same-site, so `SameSite` alone
  wouldn't stop an uploaded page from posting to the API.
- `/mcp` accepts tokens only, never the session cookie.
- OIDC requires `CONTENT_URL` on its own hostname or `CONTENT_SANDBOX=true`,
  so uploaded pages never run on the app's origin. fileshare refuses to
  start otherwise.

## Reverse proxy

Route both hostnames to `fileshare:8080` (or `127.0.0.1:8080`). The proxy
must:

- **Pass the original `Host` header**, because routing depends on it (nginx:
  `proxy_set_header Host $host;`; Traefik does this by default).
- **Not limit the upload size** (`client_max_body_size 0;`). The binary
  enforces `MAX_UPLOAD_SIZE` while the upload streams in.
- **Turn request buffering off** (`proxy_request_buffering off;`), so large
  uploads stream instead of being spooled to the proxy's disk.
- **Leave `/mcp` unbuffered** (`proxy_buffering off;`). It uses SSE.
- **Append the client address to `X-Forwarded-For`**, if you use
  `WRITE_ALLOWED_NETS` (Traefik does this by default; nginx:
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`), and set
  `TRUSTED_PROXIES` (see "Internal read/write, external read-only").

### Traefik

`docker-compose.yml.sample` has the labels: one router per hostname
(`fileshare` and `fileshare-content`), both pointing at one service on port
8080. The defaults already meet the list above: Traefik passes `Host`, and it
streams request bodies and SSE without buffering or a size limit, as long as
no `buffering` middleware is attached.

The exception is the entrypoint's `readTimeout`. Since Traefik v2.11/v3 it
defaults to 60s, and it covers the whole request body, so an upload that
takes longer than that is cut off. It's static configuration and can't be set
by a label. Raise it on the entrypoint the routers use, e.g. in `traefik.yml`:

```yaml
entryPoints:
  https:
    transport:
      respondingTimeouts:
        readTimeout: 0   # no limit; fileshare's UPLOAD_IDLE_TIMEOUT catches stalled uploads
```

### Traefik: client addresses

For `WRITE_ALLOWED_NETS` to see real clients, the setup needs three things.
Traefik itself needs no extra configuration: it drops `X-Forwarded-For`
from clients it doesn't trust and sends the address the connection came
from.

**1. A fixed address for Traefik.** Docker assigns container addresses at
start, so Traefik can come back with a different one after a recreate.
fileshare would then treat Traefik as the client. If `TRUSTED_PROXIES` is
wrong, everyone is read-only (safe). It is only dangerous if that address
lies inside `WRITE_ALLOWED_NETS`: then everyone can write. Pin it in
Traefik's compose file:

```yaml
services:
  traefik:
    networks:
      traefik:
        ipv4_address: 172.30.0.2
        ipv6_address: fd00:30::2     # with IPv6, see 2.
networks:
  traefik:
    name: traefik
    enable_ipv6: true
    ipam:
      config:
        - subnet: 172.30.0.0/24
        - subnet: fd00:30::/64
```

fileshare joins that network (`external: true`, and
`traefik.docker.network=traefik` if it has several) with
`TRUSTED_PROXIES=172.30.0.2,fd00:30::2`. Keep `172.30.0.0/24` out of
`WRITE_ALLOWED_NETS`. Give containers that should write over the network
(agents using `/mcp`) a network of their own and list that.

**2. Published ports and IPv6.** When Docker publishes Traefik's ports
(`443:443`), IPv4 clients keep their address. On a network without IPv6,
though, docker-proxy relays IPv6 clients, and Traefik sees the network's
gateway (e.g. `172.30.0.1`) for all of them. Either enable IPv6 on the
Traefik network as above (with Docker's default `ip6tables`, IPv6 clients
then keep their address too), or run Traefik with `network_mode: host`. In
host mode Traefik reaches fileshare through the published
`127.0.0.1:8080`, and fileshare sees the gateway of its own network; that
gateway is then the address for `TRUSTED_PROXIES`.

**3. Anything in front of Traefik.** A router forwarding ports (NAT) needs
nothing. If another proxy, load balancer or CDN sits in front, Traefik
replaces that hop's `X-Forwarded-For` unless the entrypoint trusts it, and
fileshare sees that hop as the client:

```yaml
entryPoints:
  https:
    forwardedHeaders:
      trustedIPs: ["192.0.2.10"]   # the upstream proxy
```

**Check it**: upload once from inside and once from outside, over both
IPv4 and IPv6, with `LOG_LEVEL=info,fileshare=debug`. Successful uploads log
`share created ... client=<ip>`, and refused ones log `write refused:
read-only client` with the address. Every address shown should be the real
client, never Traefik or a Docker gateway.

## Configuration

All settings are environment variables; see `.env.sample`.

| Variable | Default | Notes |
| --- | --- | --- |
| `PUBLIC_URL` / `CONTENT_URL` | `http://localhost:8080` / = `PUBLIC_URL` | See "Two hostnames". |
| `DEFAULT_EXPIRY` / `MAX_EXPIRY` | `24h` / `30d` | Longer requested lifetimes are clamped to `MAX_EXPIRY`. |
| `MAX_UPLOAD_SIZE` | `1G` | Per upload, after unpacking. |
| `MAX_FILES` | `10000` | Files per share, on every upload path. `MAX_ZIP_ENTRIES`, the 0.1.0 name, is still read. |
| `UPLOAD_IDLE_TIMEOUT` | `60s` | Aborts an upload that sends no data for this long. |
| `MAX_CONCURRENT_UPLOADS` | `16` | Further uploads get `503`. |
| `CONTENT_SANDBOX` | `true` | Serves shares with a CSP sandbox (see "Two hostnames"). |
| `SWEEP_INTERVAL` | `5m` | |
| `DROP_GRACE` | `30m` | How long an upload link stays open for more files after its first upload. |
| `OIDC_ISSUER` | empty (no login) | Enables login; see "Users and login". |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | The OIDC client. Redirect URI: `<PUBLIC_URL>/auth/callback`. |
| `OIDC_SCOPES` | `profile email` | Requested besides `openid` (space or comma separated). |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim with the user's groups; dots descend (`realm_access.roles`). |
| `OIDC_ALLOWED_GROUPS` / `OIDC_UPLOAD_GROUPS` / `OIDC_ADMIN_GROUPS` | empty | See "Users and login". |
| `OIDC_CA_FILE` | empty | PEM file with extra CA certificates for the provider. |
| `REQUIRE_LOGIN` | `false` | Uploads and upload links only for logged-in users / their tokens. |
| `SESSION_TTL` | `12h` | Browser login lifetime. |
| `PAT_MAX_EXPIRY` | `365d` | Longest lifetime of a personal access token. |
| `UPLOAD_TOKEN` | empty (anonymous) | If set, uploads need `Authorization: Bearer …`. The web page then asks for it. |
| `MCP_API_KEY` | empty (open) | If set, `/mcp` needs `Authorization: Bearer …` or `X-API-Key`. `.env.sample` ships the placeholder `CHANGE_ME`; fileshare refuses to start while any secret still contains it (in any letter case). |
| `WRITE_ALLOWED_NETS` | empty (everyone) | CIDRs/addresses that may upload and delete; others are read-only. |
| `TRUSTED_PROXIES` | empty | Peers whose `X-Forwarded-For` is believed (the reverse proxy). |
| `MCP_ALLOWED_HOSTS` | | Extra `Host` values accepted on `/mcp`. The `PUBLIC_URL` host and loopback are always allowed. |
| `MCP_MAX_READ` / `MCP_MAX_BODY` | `5M` / `32M` | |
| `BIND` / `DATA_DIR` | `0.0.0.0:8080` / `/data` | |
| `LOG_LEVEL` | `info` | `tracing` env-filter syntax. |

Storage is one directory per share in `/data`:

- `meta.json` holds the expiry, the file list and a sha256 of the delete token.
- `files/` holds the shared files.

An upload is staged in `.tmp-<token>/` and renamed only once it's complete.
There's no database, so a backup is just the directory.

## Development

`cargo test` runs the unit tests and HTTP-level tests (`src/http_tests.rs`),
which drive the full router in-process:

- Host routing and redirects
- PUT, multipart and zip uploads
- size limit, upload token, delete
- MCP: 401 without the key; Bearer and `X-API-Key` accepted; foreign
  `Origin`/`Host` refused; a `create_share` → `read_file` → `delete_share`
  round trip
- abuse limits: oversized text fields and part headers, file count on
  every path, zip entry pre-count, stalled uploads, concurrent uploads
- content sandbox headers

The Docker build runs the same suite before compiling the release binary,
so a failing test stops CI before anything is pushed.

```sh
cd fileshare
cargo test
PUBLIC_URL=http://app.localhost:8080 CONTENT_URL=http://content.localhost:8080 \
  DATA_DIR=/tmp/fs-data cargo run
```

## Files

| File | Used by CI? | Purpose |
| --- | --- | --- |
| `Cargo.toml` / `Cargo.lock` | yes | Crate and pinned dependencies. `version` is the image tag. Run `cargo update` to pick up crate fixes, then commit the lock file. |
| `src/` | yes | `main.rs` (config, Host routing, sweeper, `healthcheck` subcommand), `http_tests.rs` (HTTP-level tests), `store.rs` (tokens, staging, zip, expiry), `upload.rs` (app-host API and page), `filedrop.rs` (upload links), `oidc.rs` (login), `users.rs` (sessions, tokens, group policy), `me.rs` (own shares and tokens), `oidc_tests.rs` (login end to end against a mock provider), `serve.rs` (content host), `mcp.rs` (MCP tools), `assets/index.html`, `assets/drop.html`, `assets/me.html`. |
| `Dockerfile` | yes | `rust:alpine` runs `cargo test`, then `cargo auditable` builds a static musl binary, which goes onto `scratch`. The image holds only the binary, `/data` and the banner text (about 5 MB, 2 files). The binary prints the startup banner itself (`LABEL de.linux-ng.image-banner=builtin`) and is its own healthcheck client. |
| `.fileshare-base-digest` | yes | Registry digest of the `rust:alpine` build image the last build used. With a scratch final stage, that's the only base. A new digest means a new toolchain and musl, which are linked into the binary. Updated automatically by CI. |
| `.env.sample` | no | Runtime settings template. Real tokens go only in the local, gitignored `.env`. |
| `docker-compose.yml.sample` | no | Template for the gitignored `docker-compose.yml`. |
| `.github/workflows/build.yml`, `.github/scripts/` | yes | The CI pipeline and its helpers: base-image digest lookup, startup banner, pinned Trivy scan. |

## Build & version tracking

[`.github/workflows/build.yml`](.github/workflows/build.yml) builds the
image from this repo's source and pushes it to
`ghcr.io/linuxrrze/fileshare-mcp` with the workflow's `GITHUB_TOKEN`.

- **Triggers:** a push touching `src/`, `Cargo.*`, `Dockerfile` or the
  workflow rebuilds. A daily check rebuilds only when the `rust:alpine` build image is
  re-published.
- **Tags:** `:<Cargo version>`, `:<version>-<YYYYMMDD>` (for rollback) and
  `:latest`.
- **Trivy:** scans the crates that `cargo auditable` embeds in the binary.
  Accept findings in `.trivyignore`, with a reason for each.
