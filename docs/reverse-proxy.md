# Reverse proxy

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
  `TRUSTED_PROXIES` (see [Access control](access-control.md#internal-readwrite-external-read-only)).

## Traefik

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

## Traefik: client addresses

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
