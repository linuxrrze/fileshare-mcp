# Users and login (OIDC)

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
  <img src="screenshots/my-shares.png" width="760" alt="The /me page: sortable list of shares and upload links with descriptions, expiry, links and delete buttons, and the personal access tokens section with a newly created token">
</p>

## Personal access tokens in use

```sh
curl -H "Authorization: Bearer fsp_…" -T report.pdf https://share.example.de/api/upload/report.pdf
curl -H "Authorization: Bearer fsp_…" "https://share.example.de/api/me/shares?sort=expires"
curl -H "Authorization: Bearer fsp_…" -X PATCH -H "Content-Type: application/json" \
     -d '{"description": "Website v2"}' https://share.example.de/api/me/shares/<token>
claude mcp add --transport http fileshare https://share.example.de/mcp --header "Authorization: Bearer fsp_…"
```

## Identity provider setup

Create a confidential OIDC client with the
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

## Groups

`OIDC_GROUPS_CLAIM` names the claim that carries a user's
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

## With the other access settings

- A logged-in user who may upload can do so **from any network**, without
  `UPLOAD_TOKEN`: logging in is how people outside `WRITE_ALLOWED_NETS` get
  write access. Everyone else is handled as before (`WRITE_ALLOWED_NETS`,
  `UPLOAD_TOKEN`).
- `REQUIRE_LOGIN=true` turns anonymous uploads off: only logged-in users
  and their tokens may upload or create upload links. Shares stay readable
  by link for everyone, and upload links stay anonymous for their
  recipients. With `MCP_API_KEY`, `/mcp` still connects, but only a
  personal access token may create shares there.
- Groups are taken at login. Sessions and tokens act with their user's
  groups from the latest login, so logging in again with fewer groups takes
  rights away in every browser at once. When a login is refused because the user lost their groups,
  their sessions end and their tokens stop working. A user removed from the
  provider entirely keeps working tokens until those expire, so keep
  `PAT_MAX_EXPIRY` moderate (default 90 days).
- With empty `OIDC_ALLOWED_GROUPS` and `OIDC_UPLOAD_GROUPS`, everyone the
  provider authenticates may log in and upload. fileshare logs a warning at
  startup; with a public provider (Google, GitHub) set at least one of them.

## Security model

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
  callback URL. The main page, `/me` and the login error pages can't be
  framed by other sites, aren't cached, and run under a strict
  Content-Security-Policy.
- Cookie-authenticated requests that change something must carry the app's
  own `Origin`. The content host is usually same-site, so `SameSite` alone
  wouldn't stop an uploaded page from posting to the API.
- `/mcp` accepts tokens only, never the session cookie. An MCP session id
  only works with the credential that opened it.
- OIDC requires `CONTENT_URL` on its own host*name* (another port isn't
  enough: browsers share cookies across ports) or `CONTENT_SANDBOX=true`,
  so uploaded pages never run on the app's origin or set its cookies.
  fileshare refuses to start otherwise.
- Revoking a token takes effect at once, even while the token is in use.
