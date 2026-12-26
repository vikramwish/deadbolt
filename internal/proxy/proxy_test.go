package proxy

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEgressProxyAllowDenySecretsAndConnect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-upstream")
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upHost, _, _ := net.SplitHostPort(upURL.Host)

	px, err := New(Options{AllowHosts: []string{upHost, "*.allowed.invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	pxURL, _ := url.Parse(px.URL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pxURL)}}

	// 1. Allowlisted HTTP request passes and records bytes.
	resp, err := client.Get(upstream.URL + "/hello")
	if err != nil {
		t.Fatalf("allowed HTTP request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok-from-upstream" {
		t.Fatalf("unexpected allowed response: %d %q", resp.StatusCode, body)
	}

	// 2. Non-allowlisted host is denied with 403.
	resp, err = client.Get("http://blocked.invalid/exfil")
	if err != nil {
		t.Fatalf("blocked HTTP call err: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted host, got %d", resp.StatusCode)
	}

	// 3. Plaintext secret pattern inside allowlisted HTTP body is blocked with 403.
	secretToken := "ghp_" + strings.Repeat("A", 24)
	resp, err = client.Post(upstream.URL+"/leak", "text/plain", bytes.NewBufferString(secretToken))
	if err != nil {
		t.Fatalf("secret leak test err: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 blocking secret leak, got %d", resp.StatusCode)
	}

	// 4. CONNECT tunnel to allowlisted loopback host passes; non-allowlisted CONNECT fails 403.
	conn, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n"))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(line, "403") {
		t.Fatalf("expected 403 on blocked CONNECT, got %q", line)
	}

	conn2, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn2.Write([]byte("CONNECT " + upURL.Host + " HTTP/1.1\r\nHost: " + upURL.Host + "\r\n\r\n"))
	br := bufio.NewReader(conn2)
	line2, _ := br.ReadString('\n')
	if !strings.Contains(line2, "200") {
		_ = conn2.Close()
		t.Fatalf("expected 200 on allowed CONNECT, got %q", line2)
	}
	_, _ = br.ReadString('\n') // blank header terminator
	_, _ = conn2.Write([]byte("GET / HTTP/1.1\r\nHost: " + upURL.Host + "\r\nConnection: close\r\n\r\n"))
	tunBody, _ := io.ReadAll(br)
	_ = conn2.Close()
	if !bytes.Contains(tunBody, []byte("ok-from-upstream")) {
		t.Fatalf("expected tunneled response, got %q", tunBody)
	}

	// Wildcard suffix matcher check.
	if ok, _ := px.isAllowed("api.allowed.invalid:443"); !ok {
		t.Fatal("expected wildcard suffix match")
	}
	if ok, _ := px.isAllowed("evilallowed.invalid:443"); ok {
		t.Fatal("wildcard must require dot boundary")
	}

	// Wait briefly for the CONNECT tunnel goroutine to finish recording its closing audit event.
	deadline := time.Now().Add(2 * time.Second)
	var events []Event
	for time.Now().Before(deadline) {
		events = px.Events()
		if len(events) >= 5 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(events) < 5 {
		t.Fatalf("expected >=5 audit events, got %d", len(events))
	}
	last := events[len(events)-1]
	if last.Method != "CONNECT" || last.Decision != "ALLOW" || last.BytesDown == 0 {
		t.Fatalf("unexpected CONNECT audit event: %+v", last)
	}
}
