//go:build proddocker && verification

package proddocker_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestVerification_FinOpsSpendReconciliation verifies exact integer micro-dollar
// settlement for deterministic non-streaming and SSE streaming responses.
func TestVerification_FinOpsSpendReconciliation(t *testing.T) {
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	globalID := seedCustomGlobalModel(t, "openai/verify-finops-"+suffix, "openai", "verify-finops-"+suffix, 2000000, 8000000)
	orgID := createVerificationOrg(t, client, "finops")
	alias := "verify-finops"
	createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-finops", prodFixturesBase+"/llm/eu/v1")
	_, rawKey := createVerificationKey(t, client, orgID, alias)

	// Mock upstream returns 100 input + 50 output tokens.
	// Cost = (100*2,000,000 + 50*8,000,000) / 1,000,000 = 200 + 400 = 600 micros.
	r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
		"model": alias, "max_tokens": 64,
		"messages": []map[string]any{{"role": "user", "content": "accounting check"}},
	}, map[string]string{"Authorization": "Bearer " + rawKey})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("finops chat failed: %d %s", r.StatusCode, string(b))
	}
	if got := r.Header.Get("X-Gateway-Cost-Micros"); got != "600" {
		t.Errorf("non-streaming cost header=%q want 600 (body usage should be 100/50)", got)
	}
	if got := waitForSpendSum(t, orgID, 600, 12*time.Second); got != 600 {
		t.Fatalf("non-streaming spend_logs sum=%d want 600", got)
	}
	t.Logf("[finops] non-streaming reconciled: header=%s spend_logs_sum=600 micros", r.Header.Get("X-Gateway-Cost-Micros"))

	// Streaming mock returns 10 input + 5 output tokens -> 20 + 40 = 60 micros.
	sr, sb := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
		"model": alias, "max_tokens": 64, "stream": true,
		"messages": []map[string]any{{"role": "user", "content": "streaming accounting check"}},
	}, map[string]string{"Authorization": "Bearer " + rawKey})
	if sr.StatusCode != http.StatusOK {
		t.Fatalf("finops stream failed: %d %s", sr.StatusCode, string(sb))
	}
	if got := waitForSpendSum(t, orgID, 660, 12*time.Second); got != 660 {
		t.Errorf("streaming+nonstreaming spend_logs sum=%d want 660", got)
	} else {
		t.Logf("[finops] streaming+nonstreaming reconciled: org=%s total_spend_logs=660 micros (sync=600, stream=60)", orgID)
	}
}

func fixtureBodies(t *testing.T, client *http.Client) []string {
	t.Helper()
	resp, data := doReq(t, client, http.MethodGet, prodFixturesBase+"/_control/llm/bodies", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fixture bodies status=%d body=%s", resp.StatusCode, string(data))
	}
	var payload struct {
		Bodies []string `json:"bodies"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal fixture bodies: %v (%s)", err, string(data))
	}
	return payload.Bodies
}

// TestVerification_ResponseCacheIsolationAndInvalidation verifies MISS-to-HIT
// caching, zero-cost cache hits, per-key and parameter isolation, and cross-replica invalidation.
func TestVerification_ResponseCacheIsolationAndInvalidation(t *testing.T) {
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)

	// Clear fixture call log.
	if resp, data := doReq(t, client, http.MethodDelete, prodFixturesBase+"/_control/llm/bodies", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("clear fixture bodies status=%d body=%s", resp.StatusCode, string(data))
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	globalID := seedCustomGlobalModel(t, "openai/verify-cache-"+suffix, "openai", "verify-cache-"+suffix, 2000000, 8000000)
	orgID := createVerificationOrg(t, client, "cache")
	alias := "verify-cache"
	createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-cache-a", prodFixturesBase+"/llm/eu/v1")
	_, keyA := createVerificationKey(t, client, orgID, alias)
	_, keyB := createVerificationKey(t, client, orgID, alias)

	cacheBody := map[string]any{
		"model": alias, "temperature": 0, "max_tokens": 32,
		"messages": []map[string]any{{"role": "user", "content": "cache correctness probe " + suffix}},
	}
	cacheHeaders := func(k string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + k, "X-Gateway-Cache-Control": "force"}
	}

	r1, b1 := doReq(t, client, http.MethodPost, prodPod1Base+"/v1/chat/completions", cacheBody, cacheHeaders(keyA))
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("cache miss request failed: %d %s", r1.StatusCode, string(b1))
	}
	if got := r1.Header.Get("X-Gateway-Cache"); got != "MISS" {
		t.Errorf("first call X-Gateway-Cache=%q want MISS", got)
	}
	r2, b2 := doReq(t, client, http.MethodPost, prodPod1Base+"/v1/chat/completions", cacheBody, cacheHeaders(keyA))
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("cache hit request failed: %d %s", r2.StatusCode, string(b2))
	}
	if got := r2.Header.Get("X-Gateway-Cache"); got != "HIT" {
		t.Errorf("second call X-Gateway-Cache=%q want HIT", got)
	}
	if got := r2.Header.Get("X-Gateway-Cost-Micros"); got != "0" {
		t.Errorf("cache hit cost=%q want 0", got)
	}

	// Different virtual key in the same org must not cross-hit.
	r3, b3 := doReq(t, client, http.MethodPost, prodPod2Base+"/v1/chat/completions", cacheBody, cacheHeaders(keyB))
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("cross-key request failed: %d %s", r3.StatusCode, string(b3))
	}
	if got := r3.Header.Get("X-Gateway-Cache"); got != "MISS" {
		t.Errorf("different virtual key X-Gateway-Cache=%q want MISS (principal isolation)", got)
	}

	// Different generation parameter must not cross-hit.
	cacheBodyDiff := map[string]any{
		"model": alias, "temperature": 0.9, "max_tokens": 32,
		"messages": []map[string]any{{"role": "user", "content": "cache correctness probe " + suffix}},
	}
	r4, b4 := doReq(t, client, http.MethodPost, prodPod2Base+"/v1/chat/completions", cacheBodyDiff, cacheHeaders(keyA))
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("different-param request failed: %d %s", r4.StatusCode, string(b4))
	}
	if got := r4.Header.Get("X-Gateway-Cache"); got != "MISS" {
		t.Errorf("different temperature X-Gateway-Cache=%q want MISS", got)
	}

	// Admin invalidation must propagate to the other replica.
	tInv := time.Now()
	mustAdminJSON(t, client, http.MethodPost, prodLBBase+"/admin/v1/cache/invalidate", map[string]any{
		"org_id": orgID, "model": alias,
	}, nil, http.StatusOK)
	invalidated := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r5, b5 := doReq(t, client, http.MethodPost, prodPod2Base+"/v1/chat/completions", cacheBody, cacheHeaders(keyA))
		if r5.StatusCode != http.StatusOK {
			t.Fatalf("post-invalidation request failed: %d %s", r5.StatusCode, string(b5))
		}
		if r5.Header.Get("X-Gateway-Cache") == "MISS" {
			invalidated = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !invalidated {
		t.Errorf("cache invalidation did not propagate to replica 2 within 5s")
	} else {
		t.Logf("[cache] MISS->HIT (cost=0), key isolation, temperature isolation, and cross-replica invalidation verified in %s",
			time.Since(tInv).Round(time.Millisecond))
	}

	// Only the upstream calls for misses should have reached the fixture.
	bodies := fixtureBodies(t, client)
	if len(bodies) < 4 {
		t.Logf("fixture saw %d upstream bodies (expected >=4 misses): %v", len(bodies), bodies)
	}
}

// TestVerification_UpstreamStreamingFaults verifies bounded handling of upstream
// 429, 500, truncated SSE, and malformed SSE fault responses.
func TestVerification_UpstreamStreamingFaults(t *testing.T) {
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	orgID := createVerificationOrg(t, client, "faults")
	faults := []struct {
		name       string
		path       string
		stream     bool
		wantStatus []int
	}{
		{name: "upstream-429", path: "/llm/fault/429/v1", stream: false, wantStatus: []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway}},
		{name: "upstream-500", path: "/llm/fault/500/v1", stream: false, wantStatus: []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusInternalServerError}},
		{name: "partial-sse", path: "/llm/fault/truncate/v1", stream: true, wantStatus: []int{http.StatusOK, http.StatusBadGateway, http.StatusServiceUnavailable}},
		{name: "bad-sse", path: "/llm/fault/bad-sse/v1", stream: true, wantStatus: []int{http.StatusOK, http.StatusBadGateway, http.StatusServiceUnavailable}},
	}

	for i, f := range faults {
		globalID := seedCustomGlobalModel(t, fmt.Sprintf("openai/verify-%s-%s-%d", f.name, suffix, i), "openai", fmt.Sprintf("verify-%s-%s-%d", f.name, suffix, i), 100000, 200000)
		alias := "verify-" + f.name
		createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-"+f.name, prodFixturesBase+f.path)
		_, rawKey := createVerificationKey(t, client, orgID, alias)

		start := time.Now()
		r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
			"model": alias, "max_tokens": 32, "stream": f.stream,
			"messages": []map[string]any{{"role": "user", "content": "fault probe"}},
		}, map[string]string{"Authorization": "Bearer " + rawKey})
		elapsed := time.Since(start)
		ok := false
		for _, want := range f.wantStatus {
			if r.StatusCode == want {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("%s: status=%d want one of %v body=%s", f.name, r.StatusCode, f.wantStatus, truncateForLog(string(b), 400))
		}
		if elapsed > 20*time.Second {
			t.Errorf("%s: request took %s, exceeded 20s fault budget", f.name, elapsed)
		}
		if f.stream && r.StatusCode == http.StatusOK && !strings.Contains(string(b), "[DONE]") && !strings.Contains(string(b), "error") {
			t.Errorf("%s: stream ended without [DONE] or structured error: %s", f.name, truncateForLog(string(b), 400))
		}
		t.Logf("%s: status=%d elapsed=%s", f.name, r.StatusCode, elapsed)
	}
}

// TestVerification_LoadFixtureSetup provisions an isolated organization, mock deployment,
// and virtual key for k6 load scenarios when VERIFY_SETUP_LOAD_FIXTURE=1.
func TestVerification_LoadFixtureSetup(t *testing.T) {
	if os.Getenv("VERIFY_SETUP_LOAD_FIXTURE") != "1" {
		t.Skip("set VERIFY_SETUP_LOAD_FIXTURE=1 to create the k6 fixture")
	}
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	globalID := seedCustomGlobalModel(t, "openai/verify-load-"+suffix, "openai", "verify-load-"+suffix, 100000, 200000)
	orgID := createVerificationOrg(t, client, "load")
	alias := "verify-load"
	createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-load", prodFixturesBase+"/llm/eu/v1")
	keyID, rawKey := createVerificationKey(t, client, orgID, alias)

	outDir := strings.TrimSpace(os.Getenv("VERIFY_REPORT_DIR"))
	if outDir == "" {
		outDir = filepath.Join("..", "verification", "reports")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("create report dir: %v", err)
	}
	payload := map[string]any{
		"base_url": prodLBBase,
		"api_key":  rawKey,
		"model":    alias,
		"org_id":   orgID,
		"key_id":   keyID,
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	path := filepath.Join(outDir, "load-fixture.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write load fixture: %v", err)
	}
	t.Logf("wrote k6 load fixture to %s", path)
}
