// Package passive collects subdomains from public, third-party data sources.
// Nothing in this package sends traffic to the target itself.
package passive

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/subsll/subsoil/internal/model"
	"github.com/subsll/subsoil/internal/webx"

	"golang.org/x/net/publicsuffix"
)

// DefaultSources are enabled unless the operator overrides --sources.
// OTX is opt-in because its passive-DNS endpoint now requires an API key.
var DefaultSources = []string{"crt.sh", "certspotter"}

// KnownSources lists every implemented source.
var KnownSources = []string{"crt.sh", "certspotter", "otx", "hackertarget"}

// Source is one passive data provider.
type Source interface {
	Name() string
	Lookup(ctx context.Context, domain string) ([]string, error)
}

// Options configures the HTTP behaviour and lets tests point sources at local
// fixture servers.
type Options struct {
	Client    *http.Client
	Timeout   time.Duration
	Endpoints map[string]string
	OTXKey    string
	NameLimit int
	// DisableCrtFallback keeps crt.sh strict instead of failing over to
	// crt.name when crt.sh is unavailable.
	DisableCrtFallback bool
	VerboseLog         func(format string, args ...any)
}

type httpSource struct {
	name         string
	url          func(base, domain string) string
	parse        func([]byte) ([]string, error)
	base         string
	client       *http.Client
	timeout      time.Duration
	attempts     int
	apiKey       string
	nameLimit    int
	fallbackBase string
	provider     string
	fallbackErr  error
	vlog         func(format string, args ...any)
}

func (s *httpSource) Name() string { return s.name }

// Provider reports the upstream that actually returned data. It differs from
// Name only when the crt.sh source had to use its crt.name fallback.
func (s *httpSource) Provider() string {
	if s.provider != "" {
		return s.provider
	}
	return s.name
}

// FallbackError reports why the primary crt.sh attempt failed, or nil when the
// primary provider answered.
func (s *httpSource) FallbackError() error { return s.fallbackErr }

func (s *httpSource) applyNameLimit(names []string, label string) []string {
	if s.nameLimit > 0 && len(names) > s.nameLimit {
		s.logf("%s: limiting %d names to %d (--max-hosts)", label, len(names), s.nameLimit)
		return names[:s.nameLimit]
	}
	return names
}

// crtBudgets splits the source budget between the primary crt.sh attempt and
// the crt.name fallback. Keeping the fallback budget reserved means a slow
// primary cannot consume the time needed to switch providers.
func (s *httpSource) crtBudgets() (primary, fallback time.Duration) {
	if s.timeout <= 0 {
		return 0, 0
	}
	fallback = s.timeout / 3
	if fallback > 15*time.Second {
		fallback = 15 * time.Second
	}
	return s.timeout - fallback, fallback
}

func (s *httpSource) logf(format string, args ...any) {
	if s.vlog != nil {
		s.vlog(format, args...)
	}
}

func (s *httpSource) Lookup(ctx context.Context, domain string) ([]string, error) {
	if s.name == "otx" && s.apiKey == "" {
		return nil, errors.New("OTX requires an API key; set SUBSOIL_OTX_KEY")
	}
	if s.name == "otx" {
		const otxTimeout = 15 * time.Second
		if s.timeout == 0 || s.timeout > otxTimeout {
			s.timeout = otxTimeout
		}
	}
	if s.name == "crt.sh" && s.fallbackBase != "" {
		primaryBudget, fallbackBudget := s.crtBudgets()
		names, primaryErr := s.lookupWithin(ctx, domain, primaryBudget)
		if primaryErr == nil {
			return names, nil
		}
		fbCtx := ctx
		cancel := func() {}
		if fallbackBudget > 0 {
			fbCtx, cancel = context.WithTimeout(ctx, fallbackBudget)
		}
		names, fbErr := s.lookupCrtName(fbCtx, domain)
		cancel()
		if fbErr == nil {
			s.provider = "crt.name"
			s.fallbackErr = primaryErr
			s.logf("crt.sh failed (%v); fallback crt.name returned %d name(s)", primaryErr, len(names))
			return names, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%v; crt.name fallback failed: %v", primaryErr, fbErr)
	}
	return s.lookupWithin(ctx, domain, s.timeout)
}

func (s *httpSource) lookupWithin(ctx context.Context, domain string, timeout time.Duration) ([]string, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	attempts := s.attempts
	if attempts <= 0 {
		attempts = 3
	}
	var lastErr error
attemptLoop:
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					lastErr = ctx.Err()
					break attemptLoop
				}
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 2 * time.Second):
			}
		}
		names, retry, err := s.fetch(ctx, domain)
		if err == nil {
			return names, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			break
		}
		if attempt < attempts-1 {
			s.logf("retrying: %v", err)
		}
	}
	if lastErr != nil && (errors.Is(lastErr, io.EOF) || errors.Is(lastErr, io.ErrUnexpectedEOF)) {
		return nil, fmt.Errorf("%s: connection closed before a response (EOF); source skipped", s.name)
	}
	if lastErr != nil && errors.Is(lastErr, context.DeadlineExceeded) {
		return nil, fmt.Errorf("%s: timed out after %s; source skipped", s.name, timeout)
	}
	return nil, lastErr
}

// lookupCrtName asks the independent crt.name CT index for subdomains. It is
// only used when crt.sh fails; returned names are attributed to crt.name.
func (s *httpSource) lookupCrtName(ctx context.Context, domain string) ([]string, error) {
	apex, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return nil, fmt.Errorf("cannot determine registrable domain for fallback: %w", err)
	}
	u := strings.TrimSuffix(s.fallbackBase, "/") + "/v1/search?" + url.Values{"apex": {apex}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", webx.RandomUA())
	req.Header.Set("Accept", "text/plain")
	s.logf("passive crt.name fallback: GET %s", req.URL)

	start := time.Now()
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crt.name: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("crt.name: read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		detail := strings.Join(strings.Fields(string(body)), " ")
		if len(detail) > 200 {
			detail = detail[:200]
		}
		if detail != "" {
			detail = ": " + detail
		}
		return nil, fmt.Errorf("crt.name: HTTP %d %s%s", resp.StatusCode, http.StatusText(resp.StatusCode), detail)
	}
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		if clean, ok := Normalize(line, domain); ok {
			if _, dup := seen[clean]; dup {
				continue
			}
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	out = s.applyNameLimit(out, "crt.name")
	s.logf("passive crt.name fallback: HTTP 200, %d name(s), %s", len(out),
		time.Since(start).Round(time.Millisecond))
	return out, nil
}

func (s *httpSource) fetch(ctx context.Context, domain string) ([]string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url(s.base, domain), nil)
	if err != nil {
		return nil, false, err
	}
	if s.name == "otx" {
		req.Header.Set("User-Agent", model.ToolName+"/"+model.Version)
	} else {
		req.Header.Set("User-Agent", webx.RandomUA())
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.8")
	if s.name == "otx" && s.apiKey != "" {
		req.Header.Set("X-OTX-API-KEY", s.apiKey)
	}
	s.logf("passive %s: GET %s", s.name, req.URL)

	start := time.Now()
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, true, err
	}
	if resp.StatusCode != http.StatusOK {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if s.name == "otx" {
			retry = false
		}
		msg := fmt.Sprintf("%s: HTTP %d %s", s.name, resp.StatusCode, http.StatusText(resp.StatusCode))
		if s.name == "crt.sh" && (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable) {
			msg += " (upstream overloaded)"
		}
		var apiErr struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Detail != "" {
			detail := apiErr.Detail
			if len(detail) > 300 {
				detail = detail[:300]
			}
			msg += ": " + detail
		}
		return nil, retry, errors.New(msg)
	}

	raw, err := s.parse(body)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", s.name, err)
	}

	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, n := range raw {
		if clean, ok := Normalize(n, domain); ok {
			if _, dup := seen[clean]; dup {
				continue
			}
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	out = s.applyNameLimit(out, s.name)
	s.logf("passive %s: HTTP %d, %d name(s), %s", s.name, resp.StatusCode, len(out),
		time.Since(start).Round(time.Millisecond))
	return out, false, nil
}

// NewSource builds a source by name. Unknown names return nil, false.
func NewSource(name string, opts Options) (Source, bool) {
	customClient := opts.Client != nil
	if opts.Client == nil {
		opts.Client = webx.NewClient(opts.Timeout, false)
	}
	base := opts.Endpoints[name]
	if base == "" {
		base = defaultBase[name]
	}
	if base == "" {
		return nil, false
	}
	s := &httpSource{
		name: name, base: base, client: opts.Client, timeout: opts.Timeout, attempts: 3,
		apiKey: opts.OTXKey, nameLimit: opts.NameLimit, vlog: opts.VerboseLog,
	}
	if name == "crt.sh" {
		// crt.sh is routinely slow and intermittently gateway-erroring. Give it
		// one extra attempt and fall back to the independent crt.name CT index
		// when it still fails.
		s.attempts = 4
		if !opts.DisableCrtFallback {
			s.fallbackBase = opts.Endpoints["crt.name"]
			if s.fallbackBase == "" {
				s.fallbackBase = defaultBase["crt.name"]
			}
		}
	}
	switch name {
	case "crt.sh":
		s.url = func(base, domain string) string {
			q := url.Values{}
			q.Set("q", "%."+domain)
			q.Set("output", "json")
			return strings.TrimSuffix(base, "/") + "/?" + q.Encode()
		}
		s.parse = parseCrtSh
	case "certspotter":
		s.url = func(base, domain string) string {
			q := url.Values{}
			q.Set("domain", domain)
			q.Set("include_subdomains", "true")
			q.Set("expand", "dns_names")
			return strings.TrimSuffix(base, "/") + "/v1/issuances?" + q.Encode()
		}
		s.parse = parseCertSpotter
	case "otx":
		// OTX frequently returns 502/504; fail over to the next source instead
		// of retrying the same gateway for a minute. A dropped connection gets
		// one retry; HTTP error responses do not.
		s.attempts = 2
		if !customClient {
			if tr, ok := s.client.Transport.(*http.Transport); ok {
				clone := tr.Clone()
				clone.ForceAttemptHTTP2 = false
				s.client = &http.Client{Transport: clone, Timeout: s.client.Timeout}
			}
		}
		s.url = func(base, domain string) string {
			// base is https://otx.alienvault.com/api
			return strings.TrimSuffix(base, "/") + "/v1/indicators/domain/" + url.PathEscape(domain) + "/passive_dns"
		}
		s.parse = parseOTX
	case "hackertarget":
		s.url = func(base, domain string) string {
			q := url.Values{}
			q.Set("q", domain)
			return strings.TrimSuffix(base, "/") + "/hostsearch/?" + q.Encode()
		}
		s.parse = parseHackerTarget
	default:
		return nil, false
	}
	return s, true
}

var defaultBase = map[string]string{
	"crt.sh":       "https://crt.sh",
	"certspotter":  "https://api.certspotter.com",
	"otx":          "https://otx.alienvault.com/api",
	"hackertarget": "https://api.hackertarget.com",
	"crt.name":     "https://crt.name",
}

func parseCrtSh(body []byte) ([]string, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("bad crt.sh response: %w", err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, strings.Split(r.NameValue, "\n")...)
		out = append(out, r.CommonName)
	}
	return out, nil
}

func parseCertSpotter(body []byte) ([]string, error) {
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("bad certspotter response: %w", err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.DNSNames...)
	}
	return out, nil
}

func parseOTX(body []byte) ([]string, error) {
	var doc struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("bad OTX response: %w", err)
	}
	out := make([]string, 0, len(doc.PassiveDNS))
	for _, r := range doc.PassiveDNS {
		out = append(out, r.Hostname)
	}
	return out, nil
}

func parseHackerTarget(body []byte) ([]string, error) {
	r := csv.NewReader(bytes.NewReader(body))
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("bad hackertarget response: %w", err)
	}
	var out []string
	for _, row := range rows {
		if len(row) > 0 {
			out = append(out, row[0])
		}
	}
	return out, nil
}

// Normalize turns a certificate/PDNS name into a clean subdomain of domain.
// Wildcards are stripped; the apex, invalid labels and lookalikes are dropped.
func Normalize(name, domain string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".")
	name = strings.TrimPrefix(name, "*.")
	name = strings.TrimSpace(name)
	if name == "" || name == domain {
		return "", false
	}
	if !strings.HasSuffix(name, "."+domain) {
		return "", false
	}
	if !validName(name) {
		return "", false
	}
	return name, true
}

func validName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > 63 {
			return false
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// ErrNoSources is returned by Resolve/ResolveAll when nothing is configured.
var ErrNoSources = errors.New("passive: no sources configured")

// Outcome is one source's result, including provenance when the source had to
// switch to a fallback provider.
type Outcome struct {
	Source        string
	Provider      string
	Names         []string
	Err           error
	FallbackError error
}

type providerReporter interface {
	Provider() string
}

type fallbackReporter interface {
	FallbackError() error
}

// ResolveAll runs the configured sources concurrently and preserves the
// configured order. Provider identifies the upstream that actually answered.
func ResolveAll(ctx context.Context, domain string, names []string, opts Options) []Outcome {
	type result struct {
		idx int
		out Outcome
	}
	ch := make(chan result, len(names))
	run := 0
	for _, n := range names {
		s, ok := NewSource(n, opts)
		if !ok {
			continue
		}
		idx := run
		run++
		go func(s Source, idx int, configured string) {
			got, err := s.Lookup(ctx, domain)
			provider := s.Name()
			if p, ok := s.(providerReporter); ok {
				if actual := p.Provider(); actual != "" {
					provider = actual
				}
			}
			var fallbackErr error
			if f, ok := s.(fallbackReporter); ok {
				fallbackErr = f.FallbackError()
			}
			ch <- result{idx: idx, out: Outcome{
				Source: configured, Provider: provider, Names: got, Err: err,
				FallbackError: fallbackErr,
			}}
		}(s, idx, n)
	}
	if run == 0 {
		return []Outcome{{Source: "", Err: ErrNoSources}}
	}
	out := make([]Outcome, run)
	for i := 0; i < run; i++ {
		r := <-ch
		out[r.idx] = r.out
	}
	return out
}

// Resolve runs the configured sources concurrently. A source failure is
// returned alongside any names the other sources produced.
func Resolve(ctx context.Context, domain string, names []string, opts Options) (map[string][]string, map[string]error) {
	outcomes := ResolveAll(ctx, domain, names, opts)
	out := make(map[string][]string, len(outcomes))
	errs := make(map[string]error)
	for _, o := range outcomes {
		if o.Err != nil {
			errs[o.Source] = o.Err
			continue
		}
		out[o.Source] = o.Names
	}
	return out, errs
}
