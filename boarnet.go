// Package boarnet_traefik is a Traefik middleware that forwards a minimal
// summary of every incoming request to the BoarNet threat-intelligence API.
//
// It is observational, not protective. The middleware never blocks, delays,
// or rewrites requests — the only thing visible on the hot path is a
// non-blocking send on a buffered channel. A separate goroutine dequeues,
// looks up the visitor IP against BoarNet, and (on a known-bad match)
// batches sightings for asynchronous submission.
//
// Pairs cleanly with blocking bouncers like CrowdSec: run this alongside
// them to contribute your edge traffic as sensor data without interfering
// with their control-plane decisions.
package boarnet_traefik

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Config is the plugin's configuration schema — every field is expected to
// be passable from Traefik's static or dynamic config under the middleware
// declaration.
type Config struct {
	// IngestURL is the base URL of the BoarNet v1 API. The plugin appends
	// `/lookup` and `/sightings` to it. Default: https://www.boarnet.io/api/v1
	IngestURL string `json:"ingestURL,omitempty"`

	// Token is the bearer token minted on the BoarNet dashboard
	// (https://www.boarnet.io/dashboard/sensors). Required.
	Token string `json:"token,omitempty"`

	// EdgeID is the opaque identifier the plugin uses for this
	// installation. It is NOT the server's IP or hostname — pick a
	// random UUID at install time so BoarNet can correlate your
	// submissions without knowing who or where you are.
	EdgeID string `json:"edgeID,omitempty"`

	// FlushIntervalSeconds controls how often queued sightings are
	// posted. Default 30s.
	FlushIntervalSeconds int `json:"flushIntervalSeconds,omitempty"`

	// CacheTTLSeconds is the LRU cache freshness for lookup verdicts.
	// Default 60 — matches the Cache-Control: max-age we return.
	CacheTTLSeconds int `json:"cacheTTLSeconds,omitempty"`

	// CacheSize caps the LRU verdict cache. Default 100000 — sufficient
	// for most sites' IP cardinality per hour.
	CacheSize int `json:"cacheSize,omitempty"`

	// QueueSize is the buffered channel capacity between the hot-path
	// middleware and the background worker. When full, excess events
	// are dropped silently — we'd rather miss a sighting than add
	// latency to a request. Default 10000.
	QueueSize int `json:"queueSize,omitempty"`

	// TrustedProxiesHeader chooses which header the real client IP
	// lives in. Default "X-Forwarded-For"; set to empty to use the
	// direct connection's RemoteAddr.
	TrustedProxiesHeader string `json:"trustedProxiesHeader,omitempty"`
}

// CreateConfig is required by Traefik's plugin loader. Returns sensible
// defaults; operator config overlays on top.
func CreateConfig() *Config {
	return &Config{
		IngestURL:            "https://www.boarnet.io/api/v1",
		FlushIntervalSeconds: 30,
		CacheTTLSeconds:      60,
		CacheSize:            100000,
		QueueSize:            10000,
		TrustedProxiesHeader: "X-Forwarded-For",
	}
}

// sighting is an internal enqueue shape — what the hot path produces.
type sighting struct {
	TS      string `json:"ts"`
	SrcIP   string `json:"src_ip"`
	DstPort int    `json:"dst_port,omitempty"`
	Context struct {
		Method    string `json:"method,omitempty"`
		Path      string `json:"path,omitempty"`
		UserAgent string `json:"user_agent,omitempty"`
		Host      string `json:"host,omitempty"`
	} `json:"context,omitempty"`
}

// verdict mirrors the /api/v1/lookup response fields we care about.
type verdict struct {
	Seen              bool     `json:"seen"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

// cachedVerdict is a verdict with expiration metadata.
type cachedVerdict struct {
	v       verdict
	expires time.Time
}

// Plugin is the Traefik middleware. Kept alive for the life of the
// router; spawns one background goroutine on construction.
type Plugin struct {
	next  http.Handler
	name  string
	cfg   *Config
	queue chan sighting

	mu    sync.Mutex // guards cache
	cache map[string]cachedVerdict

	client *http.Client
}

// New is required by Traefik's plugin loader. Starts the background
// worker that owns all HTTP I/O; returns the middleware handler.
func New(ctx context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg == nil {
		cfg = CreateConfig()
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("boarnet: config.token is required")
	}
	if cfg.EdgeID == "" {
		return nil, fmt.Errorf("boarnet: config.edgeID is required — pick a random UUID per install")
	}
	if _, err := url.Parse(cfg.IngestURL); err != nil {
		return nil, fmt.Errorf("boarnet: invalid ingestURL: %w", err)
	}

	p := &Plugin{
		next:  next,
		name:  name,
		cfg:   cfg,
		queue: make(chan sighting, cfg.QueueSize),
		cache: make(map[string]cachedVerdict, 1024),
		client: &http.Client{
			// Short timeouts: out-of-band from the request path, but we
			// don't want zombie goroutines piling up if BoarNet is slow.
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
				DialContext: (&net.Dialer{
					Timeout:   4 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
			},
		},
	}

	go p.worker(ctx)
	return p, nil
}

// ServeHTTP is the HOT PATH. Everything here must be O(1) and must not
// touch the network. Extract the IP, fire-and-forget into the channel,
// and immediately defer to the next handler.
func (p *Plugin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := p.clientIP(r)
	if ip != "" {
		s := sighting{
			TS:    time.Now().UTC().Format(time.RFC3339Nano),
			SrcIP: ip,
		}
		s.Context.Method = r.Method
		s.Context.Path = r.URL.Path
		s.Context.Host = r.Host
		if ua := r.Header.Get("User-Agent"); len(ua) > 256 {
			s.Context.UserAgent = ua[:256]
		} else {
			s.Context.UserAgent = ua
		}
		// Non-blocking send. If the worker can't keep up, drop the
		// enqueue — never block the request.
		select {
		case p.queue <- s:
		default:
		}
	}
	p.next.ServeHTTP(w, r)
}

func (p *Plugin) clientIP(r *http.Request) string {
	if h := p.cfg.TrustedProxiesHeader; h != "" {
		if v := r.Header.Get(h); v != "" {
			// X-Forwarded-For can be a comma-separated chain; take the
			// first (left-most) which is the original client.
			for i := 0; i < len(v); i++ {
				if v[i] == ',' {
					return trimSpace(v[:i])
				}
			}
			return trimSpace(v)
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// worker owns all outbound HTTP. Reads from the queue, deduplicates by
// IP, consults the verdict cache, issues lookups on misses, and
// batches any `seen:true` IPs for periodic submission to /sightings.
func (p *Plugin) worker(ctx context.Context) {
	interval := time.Duration(p.cfg.FlushIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	pending := make([]sighting, 0, 128)

	for {
		select {
		case <-ctx.Done():
			return

		case s := <-p.queue:
			if v, ok := p.cached(s.SrcIP); ok {
				if v.Seen {
					pending = append(pending, s)
				}
				continue
			}
			v, err := p.lookup(ctx, s.SrcIP)
			if err != nil {
				// On lookup failure, pretend we saw nothing. We never
				// fail-closed — the plugin is purely observational.
				continue
			}
			p.cacheSet(s.SrcIP, v)
			if v.Seen {
				pending = append(pending, s)
			}

		case <-ticker.C:
			if len(pending) == 0 {
				continue
			}
			batch := make([]sighting, len(pending))
			copy(batch, pending)
			pending = pending[:0]
			go p.submit(ctx, batch)
		}
	}
}

func (p *Plugin) cached(ip string) (verdict, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.cache[ip]
	if !ok || time.Now().After(entry.expires) {
		delete(p.cache, ip)
		return verdict{}, false
	}
	return entry.v, true
}

func (p *Plugin) cacheSet(ip string, v verdict) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// If over capacity, evict an arbitrary entry. Good enough at this
	// scale — perfect LRU would need a doubly-linked list we don't
	// need for per-IP TTL caching.
	if len(p.cache) >= p.cfg.CacheSize {
		for k := range p.cache {
			delete(p.cache, k)
			break
		}
	}
	p.cache[ip] = cachedVerdict{
		v:       v,
		expires: time.Now().Add(time.Duration(p.cfg.CacheTTLSeconds) * time.Second),
	}
}

func (p *Plugin) lookup(ctx context.Context, ip string) (verdict, error) {
	endpoint := p.cfg.IngestURL + "/lookup?ip=" + url.QueryEscape(ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return verdict{}, err
	}
	// Observer-tier lookups don't require auth; sending the bearer
	// lifts us to the caller's tier (1000/hr on Participant vs 100/day
	// on Observer), which matters on busy sites.
	if p.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	}
	req.Header.Set("User-Agent", "BoarNet-Traefik/"+pluginVersion)

	resp, err := p.client.Do(req)
	if err != nil {
		return verdict{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return verdict{}, fmt.Errorf("boarnet: lookup status %d", resp.StatusCode)
	}
	var v verdict
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return verdict{}, err
	}
	return v, nil
}

func (p *Plugin) submit(ctx context.Context, batch []sighting) {
	payload := map[string]any{
		"edge_id":   p.cfg.EdgeID,
		"sent_at":   time.Now().UTC().Format(time.RFC3339Nano),
		"sightings": batch,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	endpoint := p.cfg.IngestURL + "/sightings"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "BoarNet-Traefik/"+pluginVersion)
	resp, err := p.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func trimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	return s[i:j]
}

const pluginVersion = "0.1.0"
