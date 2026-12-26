package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
}

// Event records one outbound egress attempt observed by the audit proxy.
type Event struct {
	Timestamp string `json:"timestamp"`
	Method    string `json:"method"`
	Host      string `json:"host"`
	Decision  string `json:"decision"` // ALLOW or DENY
	Reason    string `json:"reason"`
	BytesUp   int64  `json:"bytes_up"`
	BytesDown int64  `json:"bytes_down"`
	Duration  int64  `json:"duration_ms"`
}

// Options configures the loopback egress audit proxy.
type Options struct {
	AllowHosts []string // exact host or *.suffix; empty = deny all outbound traffic
	OnEvent    func(Event)
}

// Proxy is a loopback-only HTTP/HTTPS CONNECT default-deny egress audit proxy.
// For HTTPS CONNECT tunnels it records destination host, port, timing, and byte
// counts without terminating TLS or inspecting encrypted payloads.
type Proxy struct {
	allowHosts []string
	onEvent    func(Event)
	listener   net.Listener
	server     *http.Server
	client     *http.Client
	mu         sync.Mutex
	events     []Event
}

// New starts a loopback HTTP/HTTPS CONNECT audit proxy on 127.0.0.1:0.
func New(opts Options) (*Proxy, error) {
	cleaned := make([]string, 0, len(opts.AllowHosts))
	for _, h := range opts.AllowHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			cleaned = append(cleaned, h)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind loopback egress proxy: %w", err)
	}
	p := &Proxy{
		allowHosts: cleaned,
		onEvent:    opts.OnEvent,
		listener:   ln,
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = p.server.Serve(ln) }()
	return p, nil
}

// Addr returns the host:port address of the listening loopback proxy.
func (p *Proxy) Addr() string {
	return p.listener.Addr().String()
}

// URL returns the http://host:port URL suitable for HTTP_PROXY / HTTPS_PROXY.
func (p *Proxy) URL() string {
	return "http://" + p.Addr()
}

// Events returns a snapshot of all recorded egress events.
func (p *Proxy) Events() []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Event, len(p.events))
	copy(out, p.events)
	return out
}

// Close shuts down the proxy listener gracefully.
func (p *Proxy) Close() error {
	return p.server.Close()
}

func (p *Proxy) record(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	p.mu.Lock()
	p.events = append(p.events, ev)
	p.mu.Unlock()
	if p.onEvent != nil {
		p.onEvent(ev)
	}
}

func (p *Proxy) isAllowed(hostPort string) (bool, string) {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false, "empty target host"
	}
	for _, pat := range p.allowHosts {
		if strings.HasPrefix(pat, "*.") {
			suffix := strings.TrimPrefix(pat, "*")
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true, "matched wildcard allowlist " + pat
			}
		} else if host == pat {
			return true, "matched allowlist " + pat
		}
	}
	return false, "host not in egress allowlist"
}

func containsSecret(raw string) bool {
	for _, re := range secretPatterns {
		if re.MatchString(raw) {
			return true
		}
	}
	return false
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	target := r.Host
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	ok, reason := p.isAllowed(target)
	if !ok {
		p.record(Event{Method: "CONNECT", Host: target, Decision: "DENY", Reason: reason, Duration: time.Since(start).Milliseconds()})
		http.Error(w, "deadbolt egress proxy denied: "+reason, http.StatusForbidden)
		return
	}

	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		p.record(Event{Method: "CONNECT", Host: target, Decision: "DENY", Reason: "dial failed: " + err.Error(), Duration: time.Since(start).Milliseconds()})
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	var up, down int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		up, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		down, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
	p.record(Event{
		Method:    "CONNECT",
		Host:      target,
		Decision:  "ALLOW",
		Reason:    reason + " (TLS tunnel opaque; metadata audited)",
		BytesUp:   up,
		BytesDown: down,
		Duration:  time.Since(start).Milliseconds(),
	})
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	target := r.URL.Host
	if target == "" {
		target = r.Host
	}
	ok, reason := p.isAllowed(target)
	if !ok {
		p.record(Event{Method: r.Method, Host: target, Decision: "DENY", Reason: reason, Duration: time.Since(start).Milliseconds()})
		http.Error(w, "deadbolt egress proxy denied: "+reason, http.StatusForbidden)
		return
	}

	var bodyBytes []byte
	if r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		if len(b) > 64<<10 {
			p.record(Event{Method: r.Method, Host: target, Decision: "DENY", Reason: "HTTP body exceeded 64 KB inspection limit", Duration: time.Since(start).Milliseconds()})
			http.Error(w, "deadbolt egress proxy denied: body exceeds 64 KB inspection limit", http.StatusRequestEntityTooLarge)
			return
		}
		bodyBytes = b
	}

	// Scan plaintext URL, header values, and body for credential leaks.
	var scan strings.Builder
	scan.WriteString(r.URL.String())
	scan.WriteByte('\n')
	for k, vals := range r.Header {
		scan.WriteString(k)
		scan.WriteByte(':')
		scan.WriteString(strings.Join(vals, " "))
		scan.WriteByte('\n')
	}
	scan.Write(bodyBytes)
	if containsSecret(scan.String()) {
		p.record(Event{Method: r.Method, Host: target, Decision: "DENY", Reason: "credential or private key pattern detected in outbound HTTP request", BytesUp: int64(len(bodyBytes)), Duration: time.Since(start).Milliseconds()})
		http.Error(w, "deadbolt egress proxy denied: secret pattern in request", http.StatusForbidden)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	resp, err := p.client.Do(outReq)
	if err != nil {
		p.record(Event{Method: r.Method, Host: target, Decision: "DENY", Reason: "upstream error: " + err.Error(), BytesUp: int64(len(bodyBytes)), Duration: time.Since(start).Milliseconds()})
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	down, _ := io.Copy(w, resp.Body)
	p.record(Event{
		Method:    r.Method,
		Host:      target,
		Decision:  "ALLOW",
		Reason:    reason,
		BytesUp:   int64(len(bodyBytes)),
		BytesDown: down,
		Duration:  time.Since(start).Milliseconds(),
	})
}
