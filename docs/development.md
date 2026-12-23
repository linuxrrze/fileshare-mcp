# Development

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
| `src/` | yes | `main.rs` (config, Host routing, sweeper, `healthcheck` subcommand), `http_tests.rs` (HTTP-level tests), `store.rs` (tokens, staging, zip, expiry), `upload.rs` (app-host API and page), `filedrop.rs` (upload links), `oidc.rs` (login), `users.rs` (sessions, tokens, group policy), `me.rs` (own shares and tokens), `i18n.rs` (page language from cookie or `Accept-Language`), `oidc_tests.rs` (login end to end against a mock provider), `serve.rs` (content host), `mcp.rs` (MCP tools), `assets/index.html`, `assets/drop.html`, `assets/me.html`, `assets/style.css` (shared styles, inserted into the pages at `/*STYLE*/`), `assets/i18n.js` and `assets/ui.js` (translation helper; top bar and tabs; inserted at `/*I18N*/`; each page keeps its own English and German strings in `STRINGS`). |
| `Dockerfile` | yes | `rust:alpine` runs `cargo test`, then `cargo auditable` builds a static musl binary, which goes onto `scratch`. The image holds only the binary, `/data` and the banner text (about 5 MB, 2 files). The binary prints the startup banner itself (`LABEL de.linux-ng.image-banner=builtin`) and is its own healthcheck client. |
| `.fileshare-base-digest` | yes | Registry digest of the `rust:alpine` build image the last build used. With a scratch final stage, that's the only base. A new digest means a new toolchain and musl, which are linked into the binary. Updated automatically by CI. |
| `.env.sample` | no | Runtime settings template. Real tokens go only in the local, gitignored `.env`. |
| `docker-compose.yml.sample` | no | Template for the gitignored `docker-compose.yml`. |
| `.github/workflows/build.yml`, `.github/scripts/` | yes | The CI pipeline and its helpers: base-image digest lookup, startup banner, pinned Trivy scan. |

## Build & version tracking

[`.github/workflows/build.yml`](../.github/workflows/build.yml) builds the
image from this repo's source and pushes it to
`ghcr.io/linuxrrze/fileshare-mcp` with the workflow's `GITHUB_TOKEN`.

- **Triggers:** a push to any branch touching `src/`, `Cargo.*`,
  `Dockerfile`, `.dockerignore`, `.trivyignore` or the workflow rebuilds.
  Documentation changes don't. A daily check rebuilds only when the
  `rust:alpine` build image is re-published.
- **Tags:** `main` publishes `:<Cargo version>`, `:<version>-<YYYYMMDD>`
  (for rollback) and `:latest`, and records the base image digest. Other
  branches get the same build, tests and scan, published only as
  `:branch-<name>` (e.g. `:branch-feature-users`) for test deployments.
- **Base image:** the build uses exactly the `rust:alpine` digest the
  check step looked up (`--build-context` pins the `FROM` to it), so the
  recorded digest is the one in the image.
- **Permissions:** the build job can read the repo and push images; only a
  separate small job on `main` (`record`) may push the digest commit. The
  checkout action is pinned to a commit, and values from outside (the
  registry's digest, the tag) reach shell steps through environment
  variables, checked first.
- **Trivy:** scans the crates that `cargo auditable` embeds in the binary.
  Accept findings in `.trivyignore`, with a reason for each.
