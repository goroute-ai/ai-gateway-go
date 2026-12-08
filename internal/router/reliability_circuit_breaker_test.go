package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestCircuitProbeLeaseIsSharedAcrossManagersAndRecoveryClearsState(t *testing.T) {
	ctx := context.Background()
	redisServer := miniredis.RunT(t)
	newManager := func() *ReliabilityManager {
		rf := storage.NewRedisFabric(redisServer.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })
		return NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf, config.RouterConfig{})
	}
	first := newManager()
	second := newManager()
	const deploymentID = "shared-probe"

	first.tripCooldown(ctx, deploymentID, 1)
	if first.GetCircuitState(ctx, deploymentID) != CircuitOpen || second.GetCircuitState(ctx, deploymentID) != CircuitOpen {
		t.Fatal("expected both managers to observe the shared open circuit")
	}
	redisServer.FastForward(time.Second)
	if first.GetCircuitState(ctx, deploymentID) != CircuitHalfOpen || second.GetCircuitState(ctx, deploymentID) != CircuitHalfOpen {
		t.Fatal("expected both managers to observe half-open after cooldown expiry")
	}

	start := make(chan struct{})
	results := make(chan struct {
		manager *ReliabilityManager
		allowed bool
		token   string
	}, 2)
	var wg sync.WaitGroup
	for _, manager := range []*ReliabilityManager{first, second} {
		wg.Add(1)
		go func(manager *ReliabilityManager) {
			defer wg.Done()
			<-start
			allowed, token := manager.allowDeploymentRequest(ctx, deploymentID)
			results <- struct {
				manager *ReliabilityManager
				allowed bool
				token   string
			}{manager: manager, allowed: allowed, token: token}
		}(manager)
	}
	close(start)
	wg.Wait()
	close(results)
	allowed := 0
	var probeManager *ReliabilityManager
	var probe *domain.Deployment
	for result := range results {
		if result.allowed {
			allowed++
			probeManager = result.manager
			probe = &domain.Deployment{ID: deploymentID, CircuitProbeToken: result.token}
		}
	}
	if allowed != 1 {
		t.Fatalf("expected exactly one cross-manager probe, got %d", allowed)
	}

	if probe.CircuitProbeToken == "" {
		t.Fatal("shared half-open probe did not return its ownership token")
	}
	second.recordSuccess(ctx, &domain.Deployment{ID: deploymentID})
	if first.GetCircuitState(ctx, deploymentID) != CircuitHalfOpen {
		t.Fatal("request without the probe token cleared the shared half-open state")
	}
	probeManager.recordFailure(ctx, probe, 3, 1)
	if first.GetCircuitState(ctx, deploymentID) != CircuitOpen || second.GetCircuitState(ctx, deploymentID) != CircuitOpen {
		t.Fatal("failed probe did not restore the shared cooldown")
	}
	redisServer.FastForward(time.Second)
	probeAllowed, token := probeManager.allowDeploymentRequest(ctx, deploymentID)
	if !probeAllowed {
		t.Fatal("expected a recovery probe after the retried cooldown")
	}
	probe = &domain.Deployment{ID: deploymentID, CircuitProbeToken: token}
	other := managerOtherThan(first, second, probeManager)
	if otherAllowed, _ := other.allowDeploymentRequest(ctx, deploymentID); otherAllowed {
		t.Fatal("second manager acquired a probe while the shared lease was active")
	}

	probeManager.recordSuccess(ctx, probe)
	if first.GetCircuitState(ctx, deploymentID) != CircuitClosed || second.GetCircuitState(ctx, deploymentID) != CircuitClosed {
		t.Fatal("successful probe did not clear shared circuit state")
	}
	firstAllowed, _ := first.allowDeploymentRequest(ctx, deploymentID)
	secondAllowed, _ := second.allowDeploymentRequest(ctx, deploymentID)
	if !firstAllowed || !secondAllowed {
		t.Fatal("closed circuit should admit normal requests from both managers")
	}
}

func TestCircuitProbeLeaseExpiresAfterProbeProcessStops(t *testing.T) {
	ctx := context.Background()
	redisServer := miniredis.RunT(t)
	rf1 := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	rf2 := storage.NewRedisFabric(redisServer.Addr(), "", 0)
	t.Cleanup(func() { _ = rf1.Close() })
	t.Cleanup(func() { _ = rf2.Close() })
	first := NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf1, config.RouterConfig{})
	second := NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf2, config.RouterConfig{})

	first.tripCooldown(ctx, "lease-expiry", 1)
	redisServer.FastForward(time.Second)
	if allowed, _ := first.allowDeploymentRequest(ctx, "lease-expiry"); !allowed {
		t.Fatal("first manager should acquire the probe lease")
	}
	if allowed, _ := second.allowDeploymentRequest(ctx, "lease-expiry"); allowed {
		t.Fatal("second manager acquired an active probe lease")
	}

	redisServer.FastForward(circuitProbeLeaseTTL + time.Second)
	if allowed, _ := second.allowDeploymentRequest(ctx, "lease-expiry"); !allowed {
		t.Fatal("expired probe lease did not allow another recovery probe")
	}
}

func managerOtherThan(first, second, selected *ReliabilityManager) *ReliabilityManager {
	if selected == first {
		return second
	}
	return first
}

func redisClusterSlot(key string) uint16 {
	hashKey := key
	if s := strings.IndexByte(key, '{'); s >= 0 {
		if e := strings.IndexByte(key[s+1:], '}'); e > 0 {
			hashKey = key[s+1 : s+1+e]
		}
	}
	var crc uint16
	for i := 0; i < len(hashKey); i++ {
		crc ^= uint16(hashKey[i]) << 8
		for b := 0; b < 8; b++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc % 16384
}

func TestCircuitKeysAlignToSameClusterSlot(t *testing.T) {
	for _, depID := range []string{"dep-openai-1", ""} {
		keys := circuitKeys(depID)
		if len(keys) != 4 {
			t.Fatalf("circuitKeys(%q) len = %d, want 4", depID, len(keys))
		}
		wantTag := "{dep:" + depID + "}"
		if depID == "" {
			wantTag = "{dep:default}"
		}
		wantSlot := redisClusterSlot(keys[0])
		for i, k := range keys {
			if !strings.Contains(k, wantTag) {
				t.Fatalf("circuitKeys(%q)[%d] = %q, missing tag %q", depID, i, k, wantTag)
			}
			if got := redisClusterSlot(k); got != wantSlot {
				t.Fatalf("circuitKeys(%q)[%d] = %q slot %d != slot %d", depID, i, k, got, wantSlot)
			}
		}
	}
}

func TestCircuitBreakerOpenLogsStructuredCooldownFields(t *testing.T) {
	prevLogger := logger.L()
	t.Cleanup(func() {
		logger.SetGlobal(prevLogger)
	})

	decodeOpenRecords := func(t *testing.T, raw []byte) []map[string]any {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var records []map[string]any
		for {
			var rec map[string]any
			if err := dec.Decode(&rec); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("decode JSON log record: %v (raw=%q)", err, string(raw))
			}
			if msg, _ := rec["msg"].(string); msg == "Circuit breaker tripped to OPEN" {
				records = append(records, rec)
			}
		}
		return records
	}

	assertCooldownRecord := func(t *testing.T, rec map[string]any, wantDepID string, wantDur time.Duration) {
		t.Helper()
		if got, _ := rec["component"].(string); got != "circuit_breaker" {
			t.Errorf("component = %q, want %q", got, "circuit_breaker")
		}
		if got, _ := rec["deployment_id"].(string); got != wantDepID {
			t.Errorf("deployment_id = %q, want %q", got, wantDepID)
		}

		// cooldown must be a human-readable Go duration string, never raw integer nanoseconds.
		gotCooldown, ok := rec["cooldown"].(string)
		if !ok {
			t.Fatalf("cooldown field has type %T (%v), want string duration", rec["cooldown"], rec["cooldown"])
		}
		if gotCooldown != wantDur.String() {
			t.Errorf("cooldown = %q, want %q", gotCooldown, wantDur.String())
		}

		// cooldown_ms must be exact integer milliseconds.
		gotCooldownMsNum, ok := rec["cooldown_ms"].(json.Number)
		if !ok {
			t.Fatalf("cooldown_ms field has type %T (%v), want JSON integer", rec["cooldown_ms"], rec["cooldown_ms"])
		}
		gotCooldownMs, err := gotCooldownMsNum.Int64()
		if err != nil {
			t.Fatalf("cooldown_ms %q is not an int64: %v", gotCooldownMsNum, err)
		}
		if gotCooldownMs != wantDur.Milliseconds() {
			t.Errorf("cooldown_ms = %d, want %d", gotCooldownMs, wantDur.Milliseconds())
		}
	}

	t.Run("local_trip_cooldown", func(t *testing.T) {
		var buf bytes.Buffer
		logger.SetGlobal(logger.New(logger.Config{
			Level:  "error",
			Format: "json",
			Output: &buf,
		}))

		rm := NewReliabilityManager(nil, nil, nil, nil, nil, nil, nil, config.RouterConfig{})
		rm.tripCooldownDuration(t.Context(), "dep-local-open", 60*time.Second)

		records := decodeOpenRecords(t, buf.Bytes())
		if len(records) != 1 {
			t.Fatalf("got %d open log records, want 1 (raw=%s)", len(records), buf.String())
		}
		assertCooldownRecord(t, records[0], "dep-local-open", 60*time.Second)
	})

	t.Run("redis_record_failure_trip", func(t *testing.T) {
		var buf bytes.Buffer
		logger.SetGlobal(logger.New(logger.Config{
			Level:  "error",
			Format: "json",
			Output: &buf,
		}))

		redisServer := miniredis.RunT(t)
		rf := storage.NewRedisFabric(redisServer.Addr(), "", 0)
		t.Cleanup(func() { _ = rf.Close() })
		rm := NewReliabilityManager(nil, nil, nil, nil, nil, nil, rf, config.RouterConfig{})
		tripped := rm.recordFailureWithDuration(t.Context(), &domain.Deployment{ID: "dep-redis-open"}, 1, 5*time.Second)
		if !tripped {
			t.Fatal("expected recordFailureWithDuration with threshold=1 to trip circuit breaker")
		}

		records := decodeOpenRecords(t, buf.Bytes())
		if len(records) != 1 {
			t.Fatalf("got %d open log records, want 1 (raw=%s)", len(records), buf.String())
		}
		assertCooldownRecord(t, records[0], "dep-redis-open", 5*time.Second)
	})
}
