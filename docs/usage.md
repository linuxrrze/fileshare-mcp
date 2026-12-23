# Usage

Web page, HTTP API, upload links and MCP. The examples use `https://share.example.de` as `PUBLIC_URL` and `https://share-content.example.de` as `CONTENT_URL`.

Every share gets a 128-bit random token, e.g.
`https://share-content.example.de/s/<26 chars>/`. Shares are never listed
publicly, so the token is the only way in (logged-in users see their own on
`/me`). Each upload asks for a lifetime (`30m` … `MAX_EXPIRY`). Expired shares
return 404 right away and are deleted by a sweeper every `SWEEP_INTERVAL`.
A folder or `.zip` with `index.html` + `img/logo.png` opens as a page with its
images; a single top-level folder in the zip is stripped.

## Web page

Open `PUBLIC_URL`, drop files or a folder (or paste copied files and
screenshots with Ctrl+V), choose how long the link lasts, then copy the link.
Files can be removed from the list one by one before uploading. After the
upload the link takes the place of the form; from there the share can also be
deleted again. To collect files from someone else, use the **Request Files**
tab (`PUBLIC_URL/#request`, see [Upload links](#upload-links-receiving-files)).

The pages are in English and German. They follow the browser's preferred
language (`Accept-Language`); the **English | Deutsch** switcher at the
top right of each page overrides it and remembers the choice in the
`fileshare_lang` cookie. The upload page, the recipient's upload page,
**My shares**, the login error page and the file listing of a share without
`index.html` are translated. The API's own error texts stay in English for
scripts and agents; the pages show German text for the common error
statuses. Listings on a separate `CONTENT_URL` host don't see the cookie and
go by `Accept-Language` alone.

<p align="center">
  <img src="screenshots/upload.png" width="380" alt="Upload page in English with two chosen files">
  <img src="screenshots/upload-de.png" width="380" alt="The same upload page in German">
</p>

## curl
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
| `DELETE /api/drop/<upload token>` | Closes the link; files already uploaded stay. An upload running at that moment still finishes, then the link closes. Header `X-Delete-Token`. |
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

## Upload links (receiving files)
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

## Claude Code: MCP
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
