package network

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestMaxConnsPerHostCapsConcurrentUpstreamConnections(t *testing.T) {
	var active, maxSeen atomic.Int32
	reached := make(chan struct{}, 3)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := active.Add(1)
		for {
			cur := maxSeen.Load()
			if n <= cur || maxSeen.CompareAndSwap(cur, n) {
				break
			}
		}
		select {
		case reached <- struct{}{}:
		default:
		}
		<-release
		active.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	policy, err := NewPolicy(config.OutboundSSRFConfig{
		AllowInsecureHTTP:    true,
		AllowPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	client := NewHTTPClientWithOptions(policy, HTTPClientOptions{
		RequestTimeout:        30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		StreamIdleTimeout:     30 * time.Second,
		MaxConnsPerHost:       1,
	}, nil)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, reqErr := client.Get(srv.URL)
			if reqErr != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}

	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatal("no upstream request reached the stalled handler")
	}
	time.Sleep(150 * time.Millisecond)
	if got := maxSeen.Load(); got != 1 {
		t.Fatalf("MaxConnsPerHost=1 must serialize upstream connections, observed %d concurrent", got)
	}
	releaseAll()
	wg.Wait()
}
