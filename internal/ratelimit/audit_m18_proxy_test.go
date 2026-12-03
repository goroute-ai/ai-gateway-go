package ratelimit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

type auditM18Proxy struct {
	listener net.Listener
	target   string
	dropped  atomic.Int64
	wg       sync.WaitGroup
}

func newAuditM18Proxy(t *testing.T, target string) *auditM18Proxy {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &auditM18Proxy{listener: listener, target: target}
	proxy.wg.Add(1)
	go proxy.serve()
	t.Cleanup(func() {
		_ = listener.Close()
		proxy.wg.Wait()
	})
	return proxy
}

func (p *auditM18Proxy) serve() {
	defer p.wg.Done()
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer client.Close()
			server, err := net.DialTimeout("tcp", p.target, time.Second)
			if err != nil {
				return
			}
			defer server.Close()
			command, err := readAuditM18RESPCommand(client)
			if err != nil {
				return
			}
			if _, err := server.Write(command); err != nil {
				return
			}
			// Wait for the mutation response, then close the client without forwarding it.
			_, _ = bufio.NewReader(server).ReadString('\n')
			p.dropped.Add(1)
		}()
	}
}

func readAuditM18RESPCommand(reader io.Reader) ([]byte, error) {
	r := bufio.NewReader(reader)
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(line) == 0 || line[0] != '*' {
		return nil, fmt.Errorf("expected RESP array")
	}
	count, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString(line)
	for i := 0; i < count; i++ {
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if len(header) == 0 || header[0] != '$' {
			return nil, fmt.Errorf("expected RESP bulk string")
		}
		length, err := strconv.Atoi(strings.TrimSpace(header[1:]))
		if err != nil {
			return nil, err
		}
		out.WriteString(header)
		if _, err := io.CopyN(&out, r, int64(length+2)); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func TestAuditM18ResponseLoss(t *testing.T) {
	if os.Getenv("GATEWAY_REQUIRE_LIVE_DEPS") != "1" {
		t.Skip("requires live Redis; run with GATEWAY_REQUIRE_LIVE_DEPS=1")
	}
	target := os.Getenv("GATEWAY_REDIS_ADDR")
	if target == "" {
		target = "localhost:16379"
	}
	proxy := newAuditM18Proxy(t, target)
	repo := storage.NewMemoryRepository()
	limiter := NewLimiter(storage.NewRedisFabric(proxy.listener.Addr().String(), "", 0), 60, 300)
	limiter.SetQuotaRecoveryRepository(repo)
	idCtx := &domain.IdentityContext{
		VirtualKeyID: "vk-m18-loss", OrgID: "org-m18-loss", KeyRPMLimit: 100, KeyTPMLimit: 1000,
		KeyMaxConcurrent: 10, KeyMaxBudgetMicros: 10000,
	}
	_, err := limiter.Acquire(context.Background(), idCtx, 50)
	if err == nil {
		t.Fatal("expected dropped Redis response to fail admission")
	}
	if proxy.dropped.Load() != 1 {
		t.Fatalf("expected exactly one applied mutation with dropped response, got %d", proxy.dropped.Load())
	}

	// Recover through a direct connection so the same response-loss proxy is not reused.
	recovery := NewLimiter(storage.NewRedisFabric(target, "", 0), 60, 300)
	recovery.SetQuotaRecoveryRepository(repo)
	if err := recovery.RecoverQuotaOperationsNow(context.Background()); err != nil {
		t.Fatalf("compensation recovery failed: %v", err)
	}

	// A second call to the same operation must be receipt-suppressed by the sweeper, not by re-admission.
	if err := recovery.RecoverQuotaOperationsNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys := acquireKeys(idCtx, time.Now().UTC().Unix()/60)
	value, err := storage.NewRedisFabric(target, "", 0).Client().Get(context.Background(), keys[0]).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		t.Fatal(err)
	}
	if value != "" && value != "0" {
		t.Fatalf("response-loss admission was not compensated: %q", value)
	}
}
