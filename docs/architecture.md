# Architecture and security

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
| Upload link | the token in the URL | `/d/<token>` | uploading into that one link while it's open (see [Upload links](usage.md#upload-links-receiving-files)) |
| Delete token | `X-Delete-Token` (returned on upload) | `DELETE /api/share/<token>` | deleting that share |
| Personal access token | `Authorization: Bearer fsp_…` | `/api/*`, `/mcp` | what its user may do (upload role, own shares); not token management |
| Browser login | session cookie, after OIDC login | `/`, `/me`, `/api/*` | upload (`OIDC_UPLOAD_GROUPS`), list and delete own shares, manage tokens; admins: everyone's shares |
| `MCP_API_KEY` | `Authorization: Bearer …` or `X-API-Key` | `/mcp` | the MCP tools without a user: shares it creates have no owner |
| Anonymous | none; `UPLOAD_TOKEN` if set | `/`, `/api/upload`, `/api/drop` | uploading from `WRITE_ALLOWED_NETS`; off with `REQUIRE_LOGIN` |

Credentials don't cross over: `/mcp` ignores the session cookie, the
content host never receives it (`__Host-` cookie on the app host), an MCP
session id only works with the credential that opened it, and an access
token can't create or revoke tokens. The OIDC provider is only
needed for browser logins. Tokens, share links and upload links work while
it's down.

## Shared files

Every shared file is sent with `X-Content-Type-Options: nosniff`,
`X-Robots-Tag: noindex` and `Referrer-Policy: no-referrer`. The last one
stops the secret URL from leaking to third-party assets that an uploaded
page loads.
