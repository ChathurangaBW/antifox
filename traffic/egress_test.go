package traffic

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	return addr
}

func TestEgressPolicyBlocksBeforeTarget(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	_, port, err := net.SplitHostPort(freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := Open(t.TempDir(), ":"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	proxyURL, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	var lastErr error
	for i := 0; i < 100; i++ {
		conn, err := net.Dial("tcp", proxyURL.Host)
		if err == nil {
			conn.Close()
			ready = true
			break
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("proxy did not start at %s: %v", proxyURL.Host, lastErr)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	tr.SetEgressPolicy(func(string) (bool, string) { return false, "fixture deny" })
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || hits.Load() != 0 {
		t.Fatalf("denied request reached target: status=%d hits=%d", resp.StatusCode, hits.Load())
	}

	tr.SetEgressPolicy(func(host string) (bool, string) { return host == "127.0.0.1", "" })
	resp, err = client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allowed request failed: status=%d hits=%d", resp.StatusCode, hits.Load())
	}
}
