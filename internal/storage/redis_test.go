package storage

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestNewRedisFabricAndOptions(t *testing.T) {
	t.Run("empty addr disables client", func(t *testing.T) {
		f := NewRedisFabric("", "", 0)
		if f.Client() != nil {
			t.Fatalf("expected nil client for empty addr, got %T", f.Client())
		}
		if err := f.Ping(context.Background()); !errors.Is(err, redis.Nil) {
			t.Fatalf("expected redis.Nil from Ping, got %v", err)
		}
		if _, err := f.Execute(func(rdb redis.UniversalClient) (any, error) {
			return rdb.Ping(context.Background()).Result()
		}); !errors.Is(err, redis.Nil) {
			t.Fatalf("expected redis.Nil from Execute, got %v", err)
		}
	})

	t.Run("nil or empty options disables client", func(t *testing.T) {
		if f := NewRedisFabricWithOptions(nil); f.Client() != nil {
			t.Fatalf("expected nil client for nil options, got %T", f.Client())
		}
		if f := NewRedisFabricWithOptions(&redis.UniversalOptions{}); f.Client() != nil {
			t.Fatalf("expected nil client for empty addrs, got %T", f.Client())
		}
	})

	t.Run("single addr constructs standalone client", func(t *testing.T) {
		mr := miniredis.RunT(t)
		f := NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = f.Client().Close() })

		if _, ok := f.Client().(*redis.Client); !ok {
			t.Fatalf("expected *redis.Client for single addr, got %T", f.Client())
		}
		if err := f.Ping(context.Background()); err != nil {
			t.Fatalf("Ping failed: %v", err)
		}
	})

	t.Run("multiple addrs constructs cluster client", func(t *testing.T) {
		f := NewRedisFabricWithOptions(&redis.UniversalOptions{
			Addrs: []string{"127.0.0.1:7000", "127.0.0.1:7001"},
		})
		t.Cleanup(func() { _ = f.Client().Close() })

		if _, ok := f.Client().(*redis.ClusterClient); !ok {
			t.Fatalf("expected *redis.ClusterClient for multiple addrs, got %T", f.Client())
		}
	})

	t.Run("master name constructs sentinel failover client", func(t *testing.T) {
		f := NewRedisFabricWithOptions(&redis.UniversalOptions{
			Addrs:      []string{"127.0.0.1:26379"},
			MasterName: "mymaster",
		})
		t.Cleanup(func() { _ = f.Client().Close() })

		if _, ok := f.Client().(*redis.Client); !ok {
			t.Fatalf("expected *redis.Client for sentinel failover client, got %T", f.Client())
		}
	})

	t.Run("default transport timeouts honor caller context deadlines", func(t *testing.T) {
		mr := miniredis.RunT(t)
		f := NewRedisFabric(mr.Addr(), "", 0)
		t.Cleanup(func() { _ = f.Close() })

		for name, cli := range map[string]redis.UniversalClient{
			"client":         f.client,
			"mutationClient": f.mutationClient,
		} {
			rc, ok := cli.(*redis.Client)
			if !ok {
				t.Fatalf("%s: expected *redis.Client, got %T", name, cli)
			}
			opts := rc.Options()
			if !opts.ContextTimeoutEnabled {
				t.Fatalf("%s: expected ContextTimeoutEnabled = true", name)
			}
			if opts.DialTimeout < 500*time.Millisecond {
				t.Fatalf("%s: DialTimeout = %v, want >= 500ms", name, opts.DialTimeout)
			}
			if opts.ReadTimeout < 2*time.Second {
				t.Fatalf("%s: ReadTimeout = %v, want >= 2s", name, opts.ReadTimeout)
			}
			if opts.WriteTimeout < 2*time.Second {
				t.Fatalf("%s: WriteTimeout = %v, want >= 2s", name, opts.WriteTimeout)
			}
		}

		// Verify a short caller deadline aborts a stalled TCP peer well before
		// the 2s socket fallback timeout.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			close(done)
			_ = ln.Close()
		})
		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					<-done
				}(conn)
			}
		}()

		stalled := NewRedisFabric(ln.Addr().String(), "", 0)
		t.Cleanup(func() { _ = stalled.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		defer cancel()
		start := time.Now()
		err = stalled.Ping(ctx)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected stalled Ping with 25ms deadline to fail")
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("expected 25ms caller context deadline to bound Ping, took %v", elapsed)
		}
	})
}
