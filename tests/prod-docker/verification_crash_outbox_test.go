//go:build proddocker && verification

package proddocker_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

type replicaObsMetricsSnapshot struct {
	FinOpsPoisonQuarantined  int64 `json:"finops_spend_outbox_poison_quarantined_total"`
	FinOpsOutboxPending      int64 `json:"finops_outbox_pending"`
	FinOpsOutboxDeadLetter   int64 `json:"finops_outbox_dead_letter"`
	FinOpsOutboxBackpressure int64 `json:"finops_outbox_backpressure"`
}

func fetchReplicaObsMetrics(t *testing.T, client *http.Client) (replicaObsMetricsSnapshot, replicaObsMetricsSnapshot) {
	t.Helper()
	var m1, m2 replicaObsMetricsSnapshot
	mustAdminJSON(t, client, http.MethodGet, prodPod1Base+"/admin/v1/observability/metrics", nil, &m1, http.StatusOK)
	mustAdminJSON(t, client, http.MethodGet, prodPod2Base+"/admin/v1/observability/metrics", nil, &m2, http.StatusOK)
	return m1, m2
}

func waitForReplicaReady(t *testing.T, client *http.Client, baseURL string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/readyz", nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("replica %s did not return /readyz 200 within %s", baseURL, timeout)
}

// TestVerification_MidStreamCrashAndOutboxResilience verifies mid-stream replica
// SIGKILL recovery, fail-closed spend outbox backpressure (503), and corrupt
// poison outbox dead-letter quarantine without head-of-line blocking.
func TestVerification_MidStreamCrashAndOutboxResilience(t *testing.T) {
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)

	t.Run("MidStreamSIGKILLRecovery", func(t *testing.T) {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		orgID := createVerificationOrg(t, client, "crash-stream")
		alias := "verify-slow-stream"
		globalID := seedCustomGlobalModel(t, "openai/verify-slow-"+suffix, "openai", "verify-slow-"+suffix, 2000000, 8000000)
		createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-slow", prodFixturesBase+"/llm/fault/slow-stream/v1")
		_, rawKey := createVerificationKey(t, client, orgID, alias)

		// Open a live SSE stream directly to ai-gateway-1 (:18444).
		bodyJSON := fmt.Sprintf(`{"model":%q,"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"mid-stream crash test"}]}`, alias)
		req, err := http.NewRequest(http.MethodPost, prodPod1Base+"/v1/chat/completions", strings.NewReader(bodyJSON))
		if err != nil {
			t.Fatalf("build slow-stream req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+rawKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("start slow-stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on slow-stream, got %d", resp.StatusCode)
		}
		reqID := resp.Header.Get("X-Gateway-Request-Id")
		t.Logf("[crash] slow-stream started on pod1 req_id=%s", reqID)

		// Read at least 2 SSE data frames so stream is actively mid-flight.
		scanner := bufio.NewScanner(resp.Body)
		dataLines := 0
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				dataLines++
				if dataLines >= 2 {
					break
				}
			}
		}
		if dataLines < 2 {
			t.Fatalf("expected >=2 SSE data chunks before SIGKILL, got %d (err=%v)", dataLines, scanner.Err())
		}

		// Confirm durable stream_accounting_sessions row exists in PostgreSQL as request_started.
		sessStatus := strings.TrimSpace(psqlExec(t, fmt.Sprintf(
			"SELECT status FROM stream_accounting_sessions WHERE org_id='%s' ORDER BY created_at DESC LIMIT 1;",
			strings.ReplaceAll(orgID, "'", "''"),
		)))
		if sessStatus != "request_started" {
			t.Fatalf("expected active stream_accounting_sessions status='request_started' before SIGKILL, got %q", sessStatus)
		}
		t.Logf("[crash] verified durable stream_accounting_sessions row status=%q prior to SIGKILL", sessStatus)

		// Send SIGKILL to ai-gateway-1 mid-stream.
		cid := strings.TrimSpace(composeExec(t, "ps", "-q", "ai-gateway-1"))
		if cid == "" {
			t.Fatal("could not locate ai-gateway-1 container ID")
		}
		if out, err := exec.Command("docker", "kill", "-s", "SIGKILL", cid).CombinedOutput(); err != nil {
			t.Fatalf("docker kill -s SIGKILL ai-gateway-1 failed: %v (%s)", err, string(out))
		}
		t.Logf("[crash] sent SIGKILL to ai-gateway-1 (%s) mid-stream", cid[:12])

		// Ensure the interrupted client stream terminates cleanly (no hang) and restart pod1.
		doneRead := make(chan struct{})
		go func() {
			for scanner.Scan() {
			}
			close(doneRead)
		}()
		select {
		case <-doneRead:
			t.Logf("[crash] interrupted client SSE stream terminated cleanly (err=%v)", scanner.Err())
		case <-time.After(10 * time.Second):
			t.Fatal("interrupted SSE stream hung >10s after SIGKILL")
		}

		t.Cleanup(func() {
			// Ensure pod1 is running and clean up the synthetic in-flight session row so orphan checks remain clean.
			_ = exec.Command("docker", "compose", "-f", prodComposeFile, "start", "ai-gateway-1").Run()
			_ = psqlExec(t, fmt.Sprintf("DELETE FROM stream_accounting_sessions WHERE org_id='%s' AND status='request_started';", strings.ReplaceAll(orgID, "'", "''")))
		})

		tRestart := time.Now()
		_ = composeExec(t, "start", "ai-gateway-1")
		waitForReplicaReady(t, client, prodPod1Base, 45*time.Second)
		t.Logf("[crash] ai-gateway-1 restarted and passed /readyz in %s", time.Since(tRestart).Round(time.Millisecond))

		// Verify zero duplicate or negative spend_logs rows from the killed stream, and verify
		// post-recovery inference and exact FinOps settlement on pod1 still work cleanly.
		postAlias := "verify-post-crash"
		postGID := seedCustomGlobalModel(t, "openai/verify-post-crash-"+suffix, "openai", "verify-post-crash-"+suffix, 2000000, 8000000)
		createVerificationDeployment(t, client, orgID, postAlias, postGID, "openai", "sk-mock-post-crash", prodFixturesBase+"/llm/eu/v1")
		_, postKey := createVerificationKey(t, client, orgID, postAlias)

		rAfter, bAfter := doReq(t, client, http.MethodPost, prodPod1Base+"/v1/chat/completions", map[string]any{
			"model": postAlias, "max_tokens": 32,
			"messages": []map[string]any{{"role": "user", "content": "post-crash recovery check"}},
		}, map[string]string{"Authorization": "Bearer " + postKey})
		if rAfter.StatusCode != http.StatusOK {
			t.Fatalf("post-crash chat on restarted pod1 failed: status=%d body=%s", rAfter.StatusCode, string(bAfter))
		}
		if got := waitForSpendSum(t, orgID, 600, 12*time.Second); got != 600 {
			t.Errorf("post-crash org spend_logs sum=%d want 600 (no duplicate/corrupt spend)", got)
		} else {
			t.Logf("[crash] post-crash settlement verified exact: org=%s spend_logs_sum=600 micros", orgID)
		}
	})

	t.Run("SpendOutboxBackpressure503", func(t *testing.T) {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		orgID := createVerificationOrg(t, client, "outbox-bp")
		alias := "verify-outbox-bp"
		globalID := seedCustomGlobalModel(t, "openai/verify-bp-"+suffix, "openai", "verify-bp-"+suffix, 2000000, 8000000)
		createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-bp", prodFixturesBase+"/llm/eu/v1")
		_, rawKey := createVerificationKey(t, client, orgID, alias)

		before1, before2 := fetchReplicaObsMetrics(t, client)
		beforeBP := before1.FinOpsOutboxBackpressure + before2.FinOpsOutboxBackpressure

		// Always restore all 16 outbox_capacity_gauges shards to the true per-shard pending counts.
		restoreGauge := func() {
			psqlExec(t, `WITH counts AS (SELECT gauge_shard AS shard_id, COUNT(*)::BIGINT AS cnt FROM spend_event_outbox WHERE status IN ('pending','processing') GROUP BY gauge_shard) INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count, updated_at) SELECT 'spend', s.shard_id::SMALLINT, COALESCE(c.cnt, 0), NOW() FROM generate_series(0, 15) AS s(shard_id) LEFT JOIN counts c ON c.shard_id = s.shard_id ON CONFLICT (outbox_name, shard_id) DO UPDATE SET pending_count = EXCLUDED.pending_count, updated_at = NOW();`)
		}
		t.Cleanup(restoreGauge)

		// Saturate durable spend outbox gauge at ChannelBufferSize (16384) across shards.
		psqlExec(t, `UPDATE outbox_capacity_gauges SET pending_count = CASE WHEN shard_id = 0 THEN 16384 ELSE 0 END WHERE outbox_name = 'spend';`)

		rBP, bBP := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
			"model": alias, "max_tokens": 32,
			"messages": []map[string]any{{"role": "user", "content": "backpressure probe"}},
		}, map[string]string{"Authorization": "Bearer " + rawKey})
		if rBP.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected fail-closed 503 when spend outbox gauge is saturated, got %d: %s", rBP.StatusCode, string(bBP))
		}
		after1, after2 := fetchReplicaObsMetrics(t, client)
		afterBP := after1.FinOpsOutboxBackpressure + after2.FinOpsOutboxBackpressure
		t.Logf("[outbox-bp] saturated gauge rejected request fail-closed with 503 (backpressure_metric: %d -> %d)", beforeBP, afterBP)
		if afterBP <= beforeBP {
			t.Errorf("expected finops_outbox_backpressure to increment across replicas (before=%d after=%d)", beforeBP, afterBP)
		}

		// Restore gauge and verify immediate recovery and exact settlement.
		restoreGauge()
		rOK, bOK := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
			"model": alias, "max_tokens": 32,
			"messages": []map[string]any{{"role": "user", "content": "post-backpressure recovery"}},
		}, map[string]string{"Authorization": "Bearer " + rawKey})
		if rOK.StatusCode != http.StatusOK {
			t.Fatalf("post-backpressure request failed: status=%d body=%s", rOK.StatusCode, string(bOK))
		}
		if got := waitForSpendSum(t, orgID, 600, 12*time.Second); got != 600 {
			t.Errorf("post-backpressure spend_logs sum=%d want 600", got)
		} else {
			t.Logf("[outbox-bp] gauge restored; request succeeded 200 and settled exact 600 micros")
		}
	})

	t.Run("SpendOutboxDeadLetterQuarantine", func(t *testing.T) {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		poisonID := "verify-poison-" + suffix
		orgID := createVerificationOrg(t, client, "outbox-dlq")
		alias := "verify-outbox-dlq"
		globalID := seedCustomGlobalModel(t, "openai/verify-dlq-"+suffix, "openai", "verify-dlq-"+suffix, 2000000, 8000000)
		createVerificationDeployment(t, client, orgID, alias, globalID, "openai", "sk-mock-dlq", prodFixturesBase+"/llm/eu/v1")
		_, rawKey := createVerificationKey(t, client, orgID, alias)

		before1, before2 := fetchReplicaObsMetrics(t, client)
		beforePoison := before1.FinOpsPoisonQuarantined + before2.FinOpsPoisonQuarantined

		t.Cleanup(func() {
			psqlExec(t, fmt.Sprintf("DELETE FROM spend_event_outbox WHERE id = '%s';", poisonID))
			psqlExec(t, `WITH counts AS (SELECT gauge_shard AS shard_id, COUNT(*)::BIGINT AS cnt FROM spend_event_outbox WHERE status IN ('pending','processing') GROUP BY gauge_shard) INSERT INTO outbox_capacity_gauges (outbox_name, shard_id, pending_count, updated_at) SELECT 'spend', s.shard_id::SMALLINT, COALESCE(c.cnt, 0), NOW() FROM generate_series(0, 15) AS s(shard_id) LEFT JOIN counts c ON c.shard_id = s.shard_id ON CONFLICT (outbox_name, shard_id) DO UPDATE SET pending_count = EXCLUDED.pending_count, updated_at = NOW();`)
		})

		// Inject a corrupt poison outbox payload (default gauge_shard = 0) alongside a healthy billable request.
		psqlExec(t, fmt.Sprintf(`INSERT INTO spend_event_outbox (id, payload_json) VALUES ('%s', '"corrupt"');`, poisonID))
		psqlExec(t, `UPDATE outbox_capacity_gauges SET pending_count = pending_count + 1 WHERE outbox_name = 'spend' AND shard_id = 0;`)

		rGood, bGood := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
			"model": alias, "max_tokens": 32,
			"messages": []map[string]any{{"role": "user", "content": "healthy event behind poison row"}},
		}, map[string]string{"Authorization": "Bearer " + rawKey})
		if rGood.StatusCode != http.StatusOK {
			t.Fatalf("healthy request alongside poison row failed: %d %s", rGood.StatusCode, string(bGood))
		}

		// Poll until SpendWorker quarantines the corrupt row to status='dead_letter'.
		deadline := time.Now().Add(15 * time.Second)
		var status, lastErr string
		for time.Now().Before(deadline) {
			row := strings.TrimSpace(psqlExec(t, fmt.Sprintf(
				"SELECT status || '|' || COALESCE(last_error,'') FROM spend_event_outbox WHERE id='%s';", poisonID,
			)))
			parts := strings.SplitN(row, "|", 2)
			if len(parts) == 2 {
				status, lastErr = parts[0], parts[1]
				if status == "dead_letter" {
					break
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		if status != "dead_letter" || lastErr == "" {
			t.Fatalf("expected poison outbox row %s to become dead_letter with last_error, got status=%q last_error=%q", poisonID, status, lastErr)
		}

		// Healthy spend event must still settle with zero head-of-line blocking.
		if got := waitForSpendSum(t, orgID, 600, 12*time.Second); got != 600 {
			t.Errorf("healthy spend_logs sum=%d want 600 (poison row blocked healthy delivery)", got)
		}

		after1, after2 := fetchReplicaObsMetrics(t, client)
		afterPoison := after1.FinOpsPoisonQuarantined + after2.FinOpsPoisonQuarantined
		rawDLQCount := strings.TrimSpace(psqlExec(t, fmt.Sprintf("SELECT COUNT(*) FROM spend_event_outbox WHERE id='%s' AND status='dead_letter';", poisonID)))
		dlqN, _ := strconv.Atoi(rawDLQCount)
		t.Logf("[outbox-dlq] poison row quarantined: status=%s last_error=%q db_dlq_rows=%d poison_metric=%d->%d healthy_spend=600",
			status, lastErr, dlqN, beforePoison, afterPoison)
		if afterPoison <= beforePoison {
			rawSnap, _ := json.Marshal([]replicaObsMetricsSnapshot{after1, after2})
			t.Errorf("expected finops_spend_outbox_poison_quarantined_total to increment across replicas (before=%d after=%d, snaps=%s)", beforePoison, afterPoison, string(rawSnap))
		}
	})
}
