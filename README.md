# BoarNet Edge Reporter — Traefik plugin

Observational Traefik middleware that correlates your site's incoming
traffic against the [BoarNet](https://www.boarnet.io) threat-intelligence
network. For any visitor IP BoarNet already knows about, the plugin
reports the sighting — your production edge becomes a contributing
sensor, enriching the data everyone benefits from.

## What it does (and doesn't)

- ✅ Every request: checks the visitor's IP against a local cache backed
  by BoarNet's `/api/v1/lookup`. Known-bad matches are queued for
  asynchronous reporting to `/api/v1/sightings`.
- ✅ Zero added request latency. The middleware hook does a single
  non-blocking channel send (~200 ns) and immediately defers to the
  next handler. All HTTP work happens off-path in a background
  goroutine.
- ✅ Fails silently. If BoarNet is unreachable, we skip the sighting —
  your users never see the failure.
- ❌ **Does not block traffic.** If you want blocking based on BoarNet
  verdicts, pair this with [CrowdSec](https://github.com/crowdsecurity/crowdsec)
  or a custom bouncer — they're fully compatible.

## Install

In your static Traefik configuration:

```yaml
experimental:
  plugins:
    boarnet:
      moduleName: github.com/Bino97/boarnet-traefik
      version: v0.1.0
```

Then declare the middleware in your dynamic config:

```yaml
http:
  middlewares:
    boarnet-reporter:
      plugin:
        boarnet:
          ingestURL: "https://www.boarnet.io/api/v1"
          token: "bn_REPLACE_ME"
          edgeID: "REPLACE-ME-WITH-A-UUID"
```

Attach it to your router(s):

```yaml
http:
  routers:
    my-app:
      rule: Host(`example.com`)
      service: my-app
      middlewares:
        - boarnet-reporter
```

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `ingestURL` | `https://www.boarnet.io/api/v1` | Base of BoarNet's v1 API. |
| `token` | **required** | Bearer token minted at [dashboard/sensors](https://www.boarnet.io/dashboard/sensors). |
| `edgeID` | **required** | Opaque identifier for this install — pick a UUID. Never your server's IP or hostname. |
| `flushIntervalSeconds` | `30` | How often queued sightings are POSTed. |
| `cacheTTLSeconds` | `60` | LRU verdict-cache freshness. Matches `/lookup`'s `Cache-Control`. |
| `cacheSize` | `100000` | Max entries in the verdict cache. |
| `queueSize` | `10000` | Buffered channel between the hot path and the worker. Events drop silently on full. |
| `trustedProxiesHeader` | `X-Forwarded-For` | Header to trust for the real client IP. Set empty to use `RemoteAddr` directly. |

## Privacy

**Your visitors' IPs do leave your network** — this is the product; BoarNet
needs to correlate sightings across the mesh to be useful.

**Your server's own IP does not** get stored or correlated by BoarNet.
The ingest endpoint deliberately:

- Does not GeoIP the submitter's public IP.
- Does not write a sensor row tied to the submitter's address.
- Identifies submissions only by (a) your bearer token, and
  (b) the opaque `edgeID` you chose — pick a UUID, not a hostname.

The one trace we can't avoid is the TCP-layer source of the submit
request, which our CDN (Vercel) sees transiently. If that matters to
you, route the plugin's outbound through a VPN / corporate egress.

See the full [Privacy Policy](https://www.boarnet.io/legal/privacy)
for what BoarNet stores and for how long.

## Pairing with CrowdSec

CrowdSec's bouncer is blocking — it returns 403 when a request matches
its list. This plugin is observational — it never blocks or delays. They
run in the same Traefik instance without conflict. A common stack:

```yaml
http:
  routers:
    my-app:
      middlewares:
        - crowdsec-bouncer   # blocks known-bad
        - boarnet-reporter   # observes + contributes
        - my-other-middleware
```

## Development

```bash
go mod tidy
go test ./...
```

The plugin runs under Yaegi at runtime in Traefik, so it must stay
on the Go standard library — no CGO, no third-party deps. The
entire plugin is one `boarnet.go` file.

## License

MIT. See [LICENSE](LICENSE).
