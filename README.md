# fileshare-mcp

Temporary file sharing behind unguessable URLs. It's a single static Rust
binary with an upload page, a curl-friendly HTTP API and an MCP endpoint for
agents. Image: `ghcr.io/linuxrrze/fileshare-mcp`.

- **Upload without an account** from the web page, curl or an agent
  (optionally gated by a token, by network or by login).
- **Unguessable links that expire.** Each share gets a 128-bit random token
  and a lifetime from 30 minutes up to `MAX_EXPIRY`. Shares are never listed
  publicly, and expired ones are deleted.
- **HTML renders in the browser.** Upload a folder or a `.zip` with
  `index.html` and its images, and the share URL opens the page. Shared
  content runs sandboxed on a separate hostname.
- **Request files** from someone else: an upload link they can use without
  an account, while only you get the link to the files.
- **Users (optional, OIDC):** log in through your identity provider, see and
  clean up your shares on a sortable list, name them with descriptions,
  create personal access tokens for scripts and agents. Group claims decide
  who may log in, upload or administer.
- **MCP** for Claude Code and other agents: create, read, list and delete
  shares, and hand out upload links for files on disk.
- **English and German.** The pages follow the browser's language, and a
  switcher at the top right of each page changes it.

Why not an existing tool: MicroBin's IDs come from a counter (guessable),
PsiTransfer always sends files as downloads, Firefox-Send forks are
download-only, and Gokapi, PicoShare and Zipline need a login to upload.

## Screenshots

Upload page, the link after an upload, and **Request files**:

<p align="center">
  <img src="docs/screenshots/upload.png" width="480" alt="Upload page: the Share Files tab with two chosen files, expiry choices and a description">
  <img src="docs/screenshots/share-link.png" width="380" alt="After an upload: the share link with copy, open, share more and delete buttons">
  <img src="docs/screenshots/request-files.png" width="380" alt="Request files: an upload link to send to someone and the private link to the files they upload">
</p>

**My shares** (`/me`), for logged-in users; the second tab holds the
personal access tokens:

<p align="center">
  <img src="docs/screenshots/my-shares.png" width="760" alt="The /me page: sortable list of shares and upload links with descriptions, expiry, and copy, open and delete actions">
</p>

The same pages in German (**Deutsch**), picked from the browser's language
or the switcher at the top right of each page:

<p align="center">
  <img src="docs/screenshots/upload-de.png" width="480" alt="Upload page in German: Dateien teilen, with two chosen files, Läuft ab nach and Beschreibung">
  <img src="docs/screenshots/share-link-de.png" width="380" alt="After an upload in German: the share link with Link kopieren, Öffnen and Jetzt löschen">
  <img src="docs/screenshots/request-files-de.png" width="380" alt="Dateien anfordern in German: an upload link to send and the private link to the uploaded files">
</p>
<p align="center">
  <img src="docs/screenshots/my-shares-de.png" width="760" alt="The /me page in German: Meine Freigaben with shares and upload links, dates as 23.12.2026 and sizes as 46,9 KiB">
</p>

## Quick start

```sh
cp docker-compose.yml.sample docker-compose.yml
cp .env.sample .env        # set PUBLIC_URL and CONTENT_URL, optionally tokens and OIDC
mkdir -p fs/data && sudo chown 1000:1000 fs/data
docker compose up -d
```

Put a TLS reverse proxy in front of both hostnames (see
[Reverse proxy](docs/reverse-proxy.md)). Then:

```sh
curl -T report.pdf https://share.example.de/api/upload/report.pdf   # prints the share URL
claude mcp add --transport http fileshare https://share.example.de/mcp \
  --header "Authorization: Bearer <MCP_API_KEY or personal access token>"
```

## Documentation

| Topic | |
| --- | --- |
| [Usage](docs/usage.md) | Web page, HTTP API, upload links, descriptions, MCP tools |
| [Architecture and security](docs/architecture.md) | The two hostnames, sandboxing, how clients connect, access methods |
| [Access control and limits](docs/access-control.md) | Internal read/write and external read-only, limits against abuse |
| [Users and login (OIDC)](docs/users-and-login.md) | Identity provider setup, groups, personal access tokens, security model |
| [Reverse proxy](docs/reverse-proxy.md) | Requirements, Traefik, real client addresses |
| [Configuration](docs/configuration.md) | All environment variables, storage layout |
| [Development](docs/development.md) | Tests, source files, CI and image tags |
