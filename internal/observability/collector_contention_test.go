package observability

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func seedCollectorWindows(c *Collector, deployments, samples int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i < deployments; i++ {
		id := fmt.Sprintf("dep-%05d", i)
		lat := &slidingWindow{}
		ttft := &slidingWindow{}
		for j := 0; j < samples; j++ {
			lat.add(int64(10 + j%250))
			ttft.add(int64(1 + j%40))
		}
		c.deployments[id] = &deploymentInternal{
			id:          id,
			name:        id,
			provider:    "openai",
			model:       "gpt-4.1-mini",
			totalReqs:   int64(samples),
			latencyHist: *lat,
			ttftHist:    *ttft,
		}
	}
	for i := 0; i < 64; i++ {
		name := fmt.Sprintf("provider-%02d", i)
		lat := &slidingWindow{}
		for j := 0; j < samples; j++ {
			lat.add(int64(5 + j%200))
		}
		c.providers[name] = &providerInternal{
			totalReqs:   int64(samples),
			latencyHist: *lat,
		}
	}
	for j := 0; j < samples; j++ {
		c.globalLatency.add(int64(j))
		c.globalTTFT.add(int64(j / 4))
		c.routingMicros.add(int64(j / 10))
	}
	c.totalRequests = int64(samples * deployments)
}

func TestCollectorSnapshotVsHotPathWriters(t *testing.T) {
	col := NewCollector()
	seedCollectorWindows(col, 2000, 64)

	var writers sync.WaitGroup
	var snapshotters sync.WaitGroup
	var records atomic.Int64
	var maxRecordNs atomic.Int64
	stop := make(chan struct{})

	for w := 0; w < 8; w++ {
		writers.Add(1)
		go func(worker int) {
			defer writers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				start := time.Now()
				col.Record(RequestObservation{
					Provider:       "openai",
					DeploymentID:   fmt.Sprintf("writer-%d", worker),
					DeploymentName: "writer",
					StatusCode:     200,
					LatencyMs:      42,
					TTFTMs:         7,
				})
				col.RecordStream(50*time.Millisecond, 5*time.Millisecond, false)
				elapsed := time.Since(start).Nanoseconds()
				records.Add(1)
				for {
					current := maxRecordNs.Load()
					if elapsed <= current || maxRecordNs.CompareAndSwap(current, elapsed) {
						break
					}
				}
			}
		}(w)
	}
	for s := 0; s < 4; s++ {
		snapshotters.Add(1)
		go func() {
			defer snapshotters.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = col.Snapshot()
				}
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	close(stop)
	writers.Wait()
	snapshotters.Wait()

	if records.Load() == 0 {
		t.Fatal("writers recorded no observations")
	}
	if ns := maxRecordNs.Load(); ns > int64(2*time.Second) {
		t.Fatalf("Record/RecordStream stalled for %v behind Snapshot", time.Duration(ns))
	}

	snap := col.Snapshot()
	if snap.TotalRequests <= 0 {
		t.Fatalf("unexpected snapshot totals: %+v", snap)
	}
	if len(snap.Deployments) == 0 || len(snap.Providers) == 0 {
		t.Fatalf("snapshot lost seeded telemetry: deployments=%d providers=%d", len(snap.Deployments), len(snap.Providers))
	}
	if snap.P99LatencyMs <= 0 || snap.P95TTFTMs <= 0 {
		t.Fatalf("expected non-zero percentile telemetry, got p99=%d p95ttft=%d", snap.P99LatencyMs, snap.P95TTFTMs)
	}
}

func BenchmarkCollectorSnapshot(b *testing.B) {
	col := NewCollector()
	seedCollectorWindows(col, 1024, 128)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := col.Snapshot()
		if len(snap.Deployments) == 0 {
			b.Fatal("empty snapshot")
		}
	}
}
