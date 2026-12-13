# Configuration

All settings are environment variables; see `.env.sample`.

| Variable | Default | Notes |
| --- | --- | --- |
| `PUBLIC_URL` / `CONTENT_URL` | `http://localhost:8080` / = `PUBLIC_URL` | See [Two hostnames](architecture.md#two-hostnames). |
| `DEFAULT_EXPIRY` / `MAX_EXPIRY` | `24h` / `30d` | Longer requested lifetimes are clamped to `MAX_EXPIRY`. |
| `MAX_UPLOAD_SIZE` | `1G` | Per upload, after unpacking. |
| `MAX_FILES` | `10000` | Files per share, on every upload path. `MAX_ZIP_ENTRIES`, the 0.1.0 name, is still read. |
| `UPLOAD_IDLE_TIMEOUT` | `60s` | Aborts an upload that sends no data for this long. |
| `UPLOAD_MAX_DURATION` | `6h` | Aborts an upload that takes longer than this in total. |
| `MAX_CONCURRENT_UPLOADS` | `16` | Further uploads get `503`. The same number caps concurrent `/mcp` requests. |
| `CONTENT_SANDBOX` | `true` | Serves shares with a CSP sandbox (see [Two hostnames](architecture.md#two-hostnames)). |
| `SWEEP_INTERVAL` | `5m` | |
| `DROP_GRACE` | `30m` | How long an upload link stays open for more files after its first upload. |
| `OIDC_ISSUER` | empty (no login) | Enables login; see [Users and login](users-and-login.md). |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – | The OIDC client. Redirect URI: `<PUBLIC_URL>/auth/callback`. |
| `OIDC_SCOPES` | `profile email` | Requested besides `openid` (space or comma separated). |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim with the user's groups; dots descend (`realm_access.roles`). |
| `OIDC_ALLOWED_GROUPS` / `OIDC_UPLOAD_GROUPS` / `OIDC_ADMIN_GROUPS` | empty | See [Users and login](users-and-login.md#groups). |
| `OIDC_CA_FILE` | empty | PEM file with extra CA certificates for the provider. |
| `REQUIRE_LOGIN` | `false` | Uploads and upload links only for logged-in users / their tokens. |
| `SESSION_TTL` | `12h` | Browser login lifetime. |
| `PAT_MAX_EXPIRY` | `90d` | Longest lifetime of a personal access token. |
| `UPLOAD_TOKEN` | empty (anonymous) | If set, uploads need `Authorization: Bearer …`. The web page then asks for it. |
| `MCP_API_KEY` | empty (open) | If set, `/mcp` needs `Authorization: Bearer …` or `X-API-Key`. `.env.sample` ships the placeholder `CHANGE_ME`; fileshare refuses to start while any secret still contains it (in any letter case). Shorter than 16 characters gives a startup warning (as for `UPLOAD_TOKEN`). Required when app and content share one host with `CONTENT_SANDBOX=false`. |
| `WRITE_ALLOWED_NETS` | empty (everyone) | CIDRs/addresses that may upload and delete; others are read-only. |
| `TRUSTED_PROXIES` | empty | Peers whose `X-Forwarded-For` is believed (the reverse proxy). |
| `MCP_ALLOWED_HOSTS` | | Extra host names the app answers on, e.g. the compose service name for `http://fileshare:8080/mcp`. The `PUBLIC_URL` and `CONTENT_URL` hosts and loopback are always allowed; any other `Host` gets `404`. |
| `MCP_MAX_READ` / `MCP_MAX_BODY` | `5M` / `8M` | `MCP_MAX_BODY` requests are held in memory: keep `MAX_CONCURRENT_UPLOADS` × `MCP_MAX_BODY` well below the container's memory limit. |
| `BIND` / `DATA_DIR` | `0.0.0.0:8080` / `/data` | |
| `LOG_LEVEL` | `info` | `tracing` env-filter syntax. |

Storage is one directory per share in `/data`:

- `meta.json` holds the expiry, the file list and a sha256 of the delete token.
- `files/` holds the shared files.

An upload is staged in `.tmp-<token>/` and renamed only once it's complete.
There's no database, so a backup is just the directory.
