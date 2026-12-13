# Access control and limits

## Internal read/write, external read-only

Set `WRITE_ALLOWED_NETS` (comma-separated CIDRs or addresses) to allow
uploads and deletes only from those networks. Everyone else gets read-only
access:

- `POST`/`PUT`/`DELETE` on `/api/*` get `403`.
- The upload page shows a notice in place of the form.
- On `/mcp`, `create_share`, `prepare_upload`, `create_drop` and
  `delete_share` are refused, while `list_share` and `read_file` keep
  working. A read-only client's MCP requests are limited to 64 KiB.
- Share links (`/s/...`) work for everyone.

If `WRITE_ALLOWED_NETS` is empty (the default), everyone may write.

Write requests from a web page of another origin are refused whatever the
network (`403`): a browser sends their `Origin`, and it must be
`PUBLIC_URL`. Otherwise any website opened by someone inside
`WRITE_ALLOWED_NETS` could make their browser upload. Scripts, curl and
agents send no `Origin` and are not affected.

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
that network and lets them write. See [Traefik: client addresses](reverse-proxy.md#traefik-client-addresses).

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

## Limits against abuse

Uploads are anonymous by default, so every upload path is bounded:

- **Size:** file bytes count against `MAX_UPLOAD_SIZE` as they stream in,
  with zips counted unpacked.
- **Multipart:** text fields such as `expires` and `unpack`, and any unknown
  fields, are capped at 1 KiB. One part's header block is capped at 16 KiB.
  The number of parts is capped at `MAX_FILES` + 16.
- **File count and depth:** a share can hold at most `MAX_FILES` files on any
  upload path, and a path at most 32 directories deep.
- **Stalled uploads:** an upload that sends nothing for `UPLOAD_IDLE_TIMEOUT`,
  or takes longer than `UPLOAD_MAX_DURATION` in total, is aborted and its
  staging directory removed.
- **Concurrency:** at most `MAX_CONCURRENT_UPLOADS` uploads run at once, and
  separately at most as many `/mcp` requests (each held in memory, up to
  `MCP_MAX_BODY`). The rest get `503` with `Retry-After`.
- **File names and descriptions:** control characters, text-direction
  overrides and zero-width characters are refused in file names and
  removed from descriptions, so `invoice‮fdp.exe` can't pass for a PDF.
- **Upload links:** the same bounds apply, with the link's own `max_size`
  and `max_files` counted across all of its uploads. A failed upload leaves
  nothing behind; a file or folder whose name clashes with an earlier one
  is refused. A link accepts uploads only until `DROP_GRACE` after its
  first one. A closed link is swept. A
  claim left by a crashed process is swept after 24 hours.

There is **no global disk quota and no per-client rate limit**. A public,
anonymous instance can be filled up with repeated uploads that last up to
`MAX_EXPIRY`. For anything reachable from the internet, either set
`UPLOAD_TOKEN` or `WRITE_ALLOWED_NETS`, or rate-limit `/api/upload` and `/mcp` at the proxy, and keep
`/data` on a filesystem whose filling up doesn't hurt other services.
