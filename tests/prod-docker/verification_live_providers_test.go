//go:build proddocker && verification

package proddocker_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type liveProviderSpec struct {
	Name            string
	Provider        string
	EnvNames        []string
	GlobalID        string
	ModelName       string
	InputMicros     int64
	OutputMicros    int64
	SupportsTools   bool
	EmbeddingsModel string
}

func liveProviders() []liveProviderSpec {
	groqModel := firstEnv("PROD_LIVE_GROQ_MODEL")
	if groqModel == "" {
		groqModel = "openai/gpt-oss-20b"
	}
	return []liveProviderSpec{
		{
			Name: "openai", Provider: "openai",
			EnvNames: []string{"OPENAI_API_KEY", "PROD_LIVE_OPENAI_API_KEY"},
			GlobalID: "openai/gpt-4o-mini", ModelName: "gpt-4o-mini",
			InputMicros: 150000, OutputMicros: 600000, SupportsTools: true,
			EmbeddingsModel: "text-embedding-3-small",
		},
		{
			Name: "anthropic", Provider: "anthropic",
			EnvNames: []string{"ANTHROPIC_API_KEY", "PROD_LIVE_ANTHROPIC_API_KEY"},
			GlobalID: "anthropic/claude-haiku-4-5-20251001", ModelName: "claude-haiku-4-5-20251001",
			InputMicros: 800000, OutputMicros: 4000000, SupportsTools: true,
		},
		{
			Name: "gemini", Provider: "gemini",
			EnvNames: []string{"GEMINI_API_KEY", "PROD_LIVE_GEMINI_API_KEY", "GATEWAY_TEST_GEMINI_API_KEY"},
			GlobalID: "gemini/gemini-2.5-flash", ModelName: "gemini-2.5-flash",
			InputMicros: 300000, OutputMicros: 2500000, SupportsTools: true,
			EmbeddingsModel: "gemini-embedding-001",
		},
		{
			Name: "groq", Provider: "groq",
			EnvNames: []string{"GROQ_API_KEY", "PROD_LIVE_GROQ_API_KEY"},
			GlobalID: "groq/" + groqModel, ModelName: groqModel,
			InputMicros: 100000, OutputMicros: 300000, SupportsTools: true,
		},
		{
			Name: "openrouter", Provider: "openrouter",
			EnvNames: []string{"OPENROUTER_API_KEY", "PROD_LIVE_OPENROUTER_API_KEY"},
			GlobalID: "openrouter/openai/gpt-4o-mini", ModelName: "openai/gpt-4o-mini",
			InputMicros: 150000, OutputMicros: 600000, SupportsTools: true,
		},
	}
}

func firstEnv(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func requireAllLiveProviders(t *testing.T) {
	t.Helper()
	if os.Getenv("VERIFY_REQUIRE_ALL_LIVE") != "1" {
		return
	}
	for _, p := range liveProviders() {
		if firstEnv(p.EnvNames...) == "" {
			t.Errorf("VERIFY_REQUIRE_ALL_LIVE=1 but no credential is configured for %s (looked for %v)", p.Name, p.EnvNames)
		}
	}
}

func newDirectHTTPClient() *http.Client {
	return &http.Client{Timeout: 25 * time.Second}
}

func directJSON(t *testing.T, client *http.Client, method, url string, headers map[string]string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal direct request: %v", err)
		}
		rdr = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new direct request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("direct %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, data
}

func preflightProvider(t *testing.T, client *http.Client, p liveProviderSpec) (int, string) {
	t.Helper()
	key := firstEnv(p.EnvNames...)
	if key == "" {
		return 0, "credential not configured"
	}
	switch p.Provider {
	case "openai":
		status, body := directJSON(t, client, http.MethodPost, "https://api.openai.com/v1/chat/completions", map[string]string{"Authorization": "Bearer " + key}, map[string]any{
			"model": p.ModelName, "max_tokens": 1,
			"messages": []map[string]any{{"role": "user", "content": "OK"}},
		})
		return status, string(body)
	case "anthropic":
		status, body := directJSON(t, client, http.MethodPost, "https://api.anthropic.com/v1/messages", map[string]string{
			"x-api-key": key, "anthropic-version": "2023-06-01",
		}, map[string]any{
			"model": p.ModelName, "max_tokens": 1,
			"messages": []map[string]any{{"role": "user", "content": "OK"}},
		})
		return status, string(body)
	case "gemini":
		status, body := directJSON(t, client, http.MethodPost,
			"https://generativelanguage.googleapis.com/v1beta/models/"+p.ModelName+":generateContent",
			map[string]string{"x-goog-api-key": key},
			map[string]any{
				"contents":         []map[string]any{{"parts": []map[string]any{{"text": "OK"}}}},
				"generationConfig": map[string]any{"maxOutputTokens": 1},
			})
		return status, string(body)
	case "groq":
		status, body := directJSON(t, client, http.MethodPost, "https://api.groq.com/openai/v1/chat/completions", map[string]string{"Authorization": "Bearer " + key}, map[string]any{
			"model": p.ModelName, "max_tokens": 1,
			"messages": []map[string]any{{"role": "user", "content": "OK"}},
		})
		return status, string(body)
	case "openrouter":
		status, body := directJSON(t, client, http.MethodPost, "https://openrouter.ai/api/v1/chat/completions", map[string]string{"Authorization": "Bearer " + key}, map[string]any{
			"model": p.ModelName, "max_tokens": 1,
			"messages": []map[string]any{{"role": "user", "content": "OK"}},
		})
		return status, string(body)
	default:
		return 0, "unknown provider"
	}
}

func createVerificationOrg(t *testing.T, client *http.Client, label string) string {
	t.Helper()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var org struct {
		ID string `json:"id"`
	}
	mustAdminJSON(t, client, http.MethodPost, prodLBBase+"/admin/v1/organizations", map[string]any{
		"name": "Verification " + label + " " + suffix, "slug": "verify-" + label + "-" + suffix,
	}, &org, http.StatusCreated)
	mustAdminJSON(t, client, http.MethodPost, prodLBBase+"/admin/v1/organizations/"+org.ID+"/subscriptions", map[string]any{
		"provider": "openai", "is_enabled": true,
	}, nil, http.StatusOK)
	return org.ID
}

func enableVerificationSubscription(t *testing.T, client *http.Client, orgID, provider string) {
	t.Helper()
	mustAdminJSON(t, client, http.MethodPost, prodLBBase+"/admin/v1/organizations/"+orgID+"/subscriptions", map[string]any{
		"provider": provider, "is_enabled": true,
	}, nil, http.StatusOK)
}

func createVerificationDeployment(t *testing.T, client *http.Client, orgID, alias, globalID, provider, apiKey, baseURL string) (string, string) {
	t.Helper()
	var cred struct {
		ID string `json:"id"`
	}
	credPayload := map[string]any{
		"org_id": orgID, "provider": provider,
		"name":    "verify-cred-" + alias + "-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		"api_key": apiKey,
	}
	if baseURL != "" {
		credPayload["base_url"] = baseURL
	}
	mustAdminJSON(t, client, http.MethodPost, prodPod1Base+"/admin/v1/credentials", credPayload, &cred, http.StatusCreated)

	var mg struct {
		ID string `json:"id"`
	}
	mustAdminJSON(t, client, http.MethodPost, prodPod1Base+"/admin/v1/model-groups", map[string]any{
		"org_id": orgID, "alias": alias, "routing_strategy": "round_robin",
	}, &mg, http.StatusCreated)

	var dep struct {
		ID string `json:"id"`
	}
	mustAdminJSON(t, client, http.MethodPost, prodPod1Base+"/admin/v1/deployments", map[string]any{
		"model_group_id": mg.ID, "global_model_id": globalID, "credential_id": cred.ID,
		"deployment_name": "verify-dep-" + alias + "-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		"tags":            []string{"verify:" + alias}, "weight": 100, "priority": 1, "timeout_ms": 15000,
	}, &dep, http.StatusCreated)
	return mg.ID, dep.ID
}

func createVerificationKey(t *testing.T, client *http.Client, orgID, alias string) (string, string) {
	t.Helper()
	var vk struct {
		ID     string `json:"id"`
		RawKey string `json:"raw_key"`
	}
	mustAdminJSON(t, client, http.MethodPost, prodPod1Base+"/admin/v1/keys", map[string]any{
		"org_id": orgID, "name": "verify-vk-" + alias + "-" + fmt.Sprintf("%d", time.Now().UnixNano()),
		"allowed_models": []string{alias},
	}, &vk, http.StatusCreated)
	return vk.ID, vk.RawKey
}

func waitForSpendSum(t *testing.T, orgID string, want int64, timeout time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var got int64
	for time.Now().Before(deadline) {
		out := strings.TrimSpace(psqlExec(t, fmt.Sprintf(
			"SELECT COALESCE(SUM(cost_micros),0) FROM spend_logs WHERE org_id='%s';",
			strings.ReplaceAll(orgID, "'", "''"),
		)))
		got, _ = strconv.ParseInt(out, 10, 64)
		if got >= want {
			return got
		}
		time.Sleep(250 * time.Millisecond)
	}
	return got
}

func truncateForLog(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func makeRedPNGDataURI(t *testing.T) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	red := color.RGBA{R: 220, G: 20, B: 20, A: 255}
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, red)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode synthetic red PNG: %v", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func setupLiveMatrixProvider(t *testing.T, client *http.Client, label, provider, globalID, modelName string, inMicros, outMicros int64, apiKey string) (string, string, string) {
	t.Helper()
	orgID := createVerificationOrg(t, client, label)
	enableVerificationSubscription(t, client, orgID, provider)
	alias := "matrix-" + label
	gid := seedCustomGlobalModel(t, globalID, provider, modelName, inMicros, outMicros)
	createVerificationDeployment(t, client, orgID, alias, gid, provider, apiKey, "")
	_, rawKey := createVerificationKey(t, client, orgID, alias)
	return orgID, alias, rawKey
}

// TestVerification_LiveProviderPreflight validates configured upstream provider credentials directly.
func TestVerification_LiveProviderPreflight(t *testing.T) {
	client := newDirectHTTPClient()
	anyConfigured := false
	for _, p := range liveProviders() {
		if firstEnv(p.EnvNames...) != "" {
			anyConfigured = true
		}
	}
	if !anyConfigured {
		t.Skip("no live provider credentials configured; load tests/verification/.env.local")
	}
	requireAllLiveProviders(t)
	for _, p := range liveProviders() {
		p := p
		t.Run(p.Name, func(t *testing.T) {
			status, body := preflightProvider(t, client, p)
			if status == 0 {
				t.Skipf("%s credential not configured", p.Name)
			}
			if status < 200 || status >= 300 {
				snippet := strings.TrimSpace(body)
				if len(snippet) > 400 {
					snippet = snippet[:400]
				}
				t.Errorf("%s preflight failed: status=%d body=%s", p.Name, status, snippet)
				return
			}
			t.Logf("%s preflight OK (status=%d, model=%s)", p.Name, status, p.ModelName)
		})
	}
}

// TestVerification_LiveProviderContract verifies non-streaming chat, SSE streaming,
// tool calls, and durable spend_logs settlement across configured live providers.
func TestVerification_LiveProviderContract(t *testing.T) {
	client := newProdTLSClient(t, false)
	direct := newDirectHTTPClient()
	anyDone := false
	for _, p := range liveProviders() {
		p := p
		t.Run(p.Name, func(t *testing.T) {
			status, body := preflightProvider(t, direct, p)
			if status == 0 {
				t.Skipf("%s credential not configured", p.Name)
			}
			if status < 200 || status >= 300 {
				snippet := strings.TrimSpace(body)
				if len(snippet) > 300 {
					snippet = snippet[:300]
				}
				t.Skipf("%s credential failed direct preflight (status=%d body=%s)", p.Name, status, snippet)
			}
			anyDone = true
			apiKey := firstEnv(p.EnvNames...)
			orgID := createVerificationOrg(t, client, p.Name)
			enableVerificationSubscription(t, client, orgID, p.Provider)
			alias := "verify-" + p.Name
			globalID := seedCustomGlobalModel(t, p.GlobalID, p.Provider, p.ModelName, p.InputMicros, p.OutputMicros)
			createVerificationDeployment(t, client, orgID, alias, globalID, p.Provider, apiKey, "")
			keyID, rawKey := createVerificationKey(t, client, orgID, alias)
			t.Logf("org=%s key=%s model=%s", orgID, keyID, p.ModelName)

			// 1. Non-streaming chat.
			tChat := time.Now()
			r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
				"model": alias, "max_tokens": 16,
				"messages": []map[string]any{{"role": "user", "content": "Reply with exactly OK"}},
			}, map[string]string{"Authorization": "Bearer " + rawKey})
			if r.StatusCode != http.StatusOK {
				t.Fatalf("non-streaming chat failed: status=%d body=%s", r.StatusCode, string(b))
			}
			if got := r.Header.Get("X-Gateway-Provider"); got != "" && got != p.Provider {
				t.Errorf("X-Gateway-Provider=%q want %q", got, p.Provider)
			}
			cost := r.Header.Get("X-Gateway-Cost-Micros")
			if cost == "" {
				t.Errorf("missing X-Gateway-Cost-Micros")
			} else if v, err := strconv.ParseInt(cost, 10, 64); err != nil || v <= 0 {
				t.Errorf("X-Gateway-Cost-Micros=%q is not a positive integer", cost)
			}
			if !strings.Contains(string(b), `"choices"`) {
				t.Errorf("non-streaming body missing choices: %s", string(b))
			}
			t.Logf("[%s] non-stream OK: status=%d latency=%s provider=%q req_id=%q cost_micros=%s",
				p.Name, r.StatusCode, time.Since(tChat).Round(time.Millisecond),
				r.Header.Get("X-Gateway-Provider"), r.Header.Get("X-Gateway-Request-Id"), cost)

			// 2. Streaming chat.
			tStream := time.Now()
			sr, sb := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
				"model": alias, "max_tokens": 16, "stream": true,
				"messages": []map[string]any{{"role": "user", "content": "Reply with exactly OK"}},
			}, map[string]string{"Authorization": "Bearer " + rawKey})
			if sr.StatusCode != http.StatusOK {
				t.Fatalf("streaming chat failed: status=%d body=%s", sr.StatusCode, string(sb))
			}
			if !strings.Contains(string(sb), "data: [DONE]") {
				t.Errorf("streaming body missing [DONE]: %s", truncateForLog(string(sb), 500))
			}
			if !strings.Contains(string(sb), `"delta"`) {
				t.Errorf("streaming body missing delta frames: %s", truncateForLog(string(sb), 500))
			}
			t.Logf("[%s] stream OK: status=%d latency=%s bytes=%d req_id=%q",
				p.Name, sr.StatusCode, time.Since(tStream).Round(time.Millisecond), len(sb), sr.Header.Get("X-Gateway-Request-Id"))

			// 3. Tool calling (soft failure is logged when a model declines to invoke the tool).
			if p.SupportsTools {
				tTool := time.Now()
				tr, tb := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model": alias, "max_tokens": 64,
					"messages": []map[string]any{{"role": "user", "content": "What is the weather in Paris? Use the get_weather tool."}},
					"tools": []map[string]any{{
						"type": "function",
						"function": map[string]any{
							"name": "get_weather", "description": "Get the current weather for a city",
							"parameters": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"city": map[string]any{"type": "string"},
								},
								"required": []string{"city"},
							},
						},
					}},
					"tool_choice": "auto",
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if tr.StatusCode != http.StatusOK {
					t.Errorf("tool-call chat failed: status=%d body=%s", tr.StatusCode, truncateForLog(string(tb), 400))
				} else if !strings.Contains(string(tb), "tool_calls") && !strings.Contains(string(tb), `"function"`) {
					t.Logf("[%s] tool-call coverage gap (status=200, latency=%s): response contained no tool_calls: %s",
						p.Name, time.Since(tTool).Round(time.Millisecond), truncateForLog(string(tb), 400))
				} else {
					t.Logf("[%s] tool-call OK: status=%d latency=%s", p.Name, tr.StatusCode, time.Since(tTool).Round(time.Millisecond))
				}
			}

			// 4. Durable spend row.
			if got := waitForSpendSum(t, orgID, 1, 12*time.Second); got < 1 {
				t.Errorf("no spend_logs row settled for org %s within 12s", orgID)
			} else {
				t.Logf("[%s] durable spend_logs settled: org=%s total_cost_micros=%d", p.Name, orgID, got)
			}
		})
	}
	if !anyDone {
		t.Skip("no live provider credentials passed preflight")
	}
}

// TestVerification_LiveProviderModalityMatrix verifies structured output, reasoning/thinking
// tokens, inline vision images, embeddings modality accounting, and native provider endpoints.
func TestVerification_LiveProviderModalityMatrix(t *testing.T) {
	client := newProdTLSClient(t, false)
	resetFixtureAuthzPolicy(t, client)
	requireAllLiveProviders(t)

	keys := map[string]string{}
	for _, p := range liveProviders() {
		if k := firstEnv(p.EnvNames...); k != "" {
			keys[p.Name] = k
		}
	}
	if len(keys) == 0 {
		t.Skip("no live provider credentials configured; load tests/verification/.env.local")
	}

	groqModel := firstEnv("PROD_LIVE_GROQ_MODEL")
	if groqModel == "" {
		groqModel = "openai/gpt-oss-20b"
	}

	t.Run("StructuredOutput", func(t *testing.T) {
		targets := []struct {
			name, provider, globalID, model string
			inMicros, outMicros             int64
			useJSONSchema                   bool
		}{
			{"openai", "openai", "openai/gpt-4o-mini", "gpt-4o-mini", 150000, 600000, true},
			{"gemini", "gemini", "gemini/gemini-2.5-flash", "gemini-2.5-flash", 300000, 2500000, true},
			{"groq", "groq", "groq/" + groqModel, groqModel, 100000, 300000, false},
			{"openrouter", "openrouter", "openrouter/openai/gpt-4o-mini", "openai/gpt-4o-mini", 150000, 600000, true},
		}
		for _, tc := range targets {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				apiKey := keys[tc.name]
				if apiKey == "" {
					t.Skipf("%s key not configured", tc.name)
				}
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "so-"+tc.name, tc.provider, tc.globalID, tc.model, tc.inMicros, tc.outMicros, apiKey)
				respFmt := map[string]any{"type": "json_object"}
				if tc.useJSONSchema {
					respFmt = map[string]any{
						"type": "json_schema",
						"json_schema": map[string]any{
							"name":   "status_check",
							"strict": true,
							"schema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"ok": map[string]any{"type": "boolean"},
								},
								"required":             []string{"ok"},
								"additionalProperties": false,
							},
						},
					}
				}
				maxTok := 64
				if tc.provider == "groq" {
					// Reasoning models like openai/gpt-oss-20b consume reasoning tokens before emitting JSON.
					maxTok = 256
				}
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":           alias,
					"max_tokens":      maxTok,
					"response_format": respFmt,
					"messages": []map[string]any{
						{"role": "system", "content": "Always respond with a single valid JSON object containing boolean key ok set to true."},
						{"role": "user", "content": "Return JSON with ok=true."},
					},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[%s] structured output failed: status=%d body=%s", tc.name, r.StatusCode, truncateForLog(string(b), 400))
				}
				var parsed struct {
					Choices []struct {
						Message struct {
							Content string `json:"content"`
						} `json:"message"`
					} `json:"choices"`
				}
				if err := json.Unmarshal(b, &parsed); err != nil || len(parsed.Choices) == 0 {
					t.Fatalf("[%s] decode response: err=%v body=%s", tc.name, err, truncateForLog(string(b), 400))
				}
				var obj map[string]any
				content := strings.TrimSpace(parsed.Choices[0].Message.Content)
				if err := json.Unmarshal([]byte(content), &obj); err != nil {
					t.Fatalf("[%s] structured output content is not valid JSON: %q (err=%v)", tc.name, content, err)
				}
				if _, ok := obj["ok"]; !ok {
					t.Errorf("[%s] structured output JSON missing 'ok' key: %+v", tc.name, obj)
				}
				t.Logf("[%s] structured output OK (%s, latency=%s, content=%s)", tc.name, respFmt["type"], time.Since(t0).Round(time.Millisecond), content)

				// Invalid response_format must return a clean 4xx, never 5xx.
				rBad, bBad := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":           alias,
					"max_tokens":      16,
					"response_format": map[string]any{"type": "invalid_format_type_xyz"},
					"messages":        []map[string]any{{"role": "user", "content": "hi"}},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if rBad.StatusCode < 400 || rBad.StatusCode >= 500 {
					t.Errorf("[%s] invalid response_format expected 4xx, got %d: %s", tc.name, rBad.StatusCode, truncateForLog(string(bBad), 300))
				} else {
					t.Logf("[%s] invalid response_format rejected cleanly with %d", tc.name, rBad.StatusCode)
				}
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[%s] expected spend_logs > 0 for org %s", tc.name, orgID)
				}
			})
		}
	})

	t.Run("ReasoningTokens", func(t *testing.T) {
		// 1. Gemini 2.5 Flash reasoning_effort and thinking tokens.
		if apiKey := keys["gemini"]; apiKey != "" {
			t.Run("gemini", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "rsn-gemini", "gemini", "gemini/gemini-2.5-flash", "gemini-2.5-flash", 300000, 2500000, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":            alias,
					"max_tokens":       128,
					"reasoning_effort": "low",
					"messages":         []map[string]any{{"role": "user", "content": "What is 17 * 19? Reply with the number."}},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[gemini] reasoning call failed: status=%d body=%s", r.StatusCode, truncateForLog(string(b), 400))
				}
				t.Logf("[gemini] reasoning OK (latency=%s, cost=%s, body=%s)", time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"), truncateForLog(string(b), 250))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[gemini] expected spend_logs > 0")
				}
			})
		}

		// 2. Groq reasoning model (openai/gpt-oss-20b).
		if apiKey := keys["groq"]; apiKey != "" {
			t.Run("groq", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "rsn-groq", "groq", "groq/"+groqModel, groqModel, 100000, 300000, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":            alias,
					"max_tokens":       128,
					"reasoning_effort": "low",
					"messages":         []map[string]any{{"role": "user", "content": "What is 17 * 19? Reply with the number."}},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[groq] reasoning call failed: status=%d body=%s", r.StatusCode, truncateForLog(string(b), 400))
				}
				t.Logf("[groq] reasoning OK (latency=%s, cost=%s, has_reasoning=%v)", time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"), strings.Contains(string(b), "reasoning"))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[groq] expected spend_logs > 0")
				}
			})
		}

		// 3. OpenAI gpt-5-nano reasoning with conflicting temperature (verifies parameter suppression).
		if apiKey := keys["openai"]; apiKey != "" {
			t.Run("openai_gpt5_nano_temp_suppression", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "rsn-oai", "openai", "openai/gpt-5-nano", "gpt-5-nano", 50000, 400000, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":            alias,
					"max_tokens":       256,
					"temperature":      0.7, // Conflicting param; reasoning adapter must suppress or drop cleanly.
					"reasoning_effort": "low",
					"messages":         []map[string]any{{"role": "user", "content": "What is 17 * 19? Reply with the number."}},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[openai/gpt-5-nano] reasoning call failed: status=%d body=%s", r.StatusCode, truncateForLog(string(b), 400))
				}
				t.Logf("[openai/gpt-5-nano] reasoning + temp suppression OK (latency=%s, dropped=%q, cost=%s)",
					time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Dropped-Params"), r.Header.Get("X-Gateway-Cost-Micros"))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[openai/gpt-5-nano] expected spend_logs > 0")
				}
			})
		}

		// 4. Anthropic extended thinking via native /v1/messages.
		if apiKey := keys["anthropic"]; apiKey != "" {
			t.Run("anthropic_thinking", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "rsn-ant", "anthropic", "anthropic/claude-haiku-4-5-20251001", "claude-haiku-4-5-20251001", 800000, 4000000, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/messages", map[string]any{
					"model":      alias,
					"max_tokens": 1200,
					"thinking":   map[string]any{"type": "enabled", "budget_tokens": 1024},
					"messages":   []map[string]any{{"role": "user", "content": "What is 17 * 19? Reply concisely with just the number."}},
				}, map[string]string{"Authorization": "Bearer " + rawKey, "anthropic-version": "2023-06-01"})
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[anthropic] thinking /v1/messages failed: status=%d body=%s", r.StatusCode, truncateForLog(string(b), 400))
				}
				t.Logf("[anthropic] thinking OK (latency=%s, has_thinking=%v, cost=%s)",
					time.Since(t0).Round(time.Millisecond), strings.Contains(string(b), `"thinking"`), r.Header.Get("X-Gateway-Cost-Micros"))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[anthropic] expected spend_logs > 0")
				}
			})
		}
	})

	t.Run("VisionInlineImage", func(t *testing.T) {
		redPNG := makeRedPNGDataURI(t)
		visionTargets := []struct {
			name, provider, globalID, model string
			inMicros, outMicros             int64
			expectUnsupported               bool
		}{
			{"openai", "openai", "openai/gpt-4o-mini", "gpt-4o-mini", 150000, 600000, false},
			{"anthropic", "anthropic", "anthropic/claude-haiku-4-5-20251001", "claude-haiku-4-5-20251001", 800000, 4000000, false},
			{"gemini", "gemini", "gemini/gemini-2.5-flash", "gemini-2.5-flash", 300000, 2500000, false},
			{"openrouter", "openrouter", "openrouter/openai/gpt-4o-mini", "openai/gpt-4o-mini", 150000, 600000, false},
			{"groq_text_only_4xx", "groq", "groq/" + groqModel, groqModel, 100000, 300000, true},
		}
		for _, tc := range visionTargets {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				apiKey := keys[tc.provider]
				if apiKey == "" {
					t.Skipf("%s key not configured", tc.provider)
				}
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "vis-"+tc.name, tc.provider, tc.globalID, tc.model, tc.inMicros, tc.outMicros, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/chat/completions", map[string]any{
					"model":      alias,
					"max_tokens": 32,
					"messages": []map[string]any{{
						"role": "user",
						"content": []map[string]any{
							{"type": "text", "text": "What single color is this square? Reply with one word."},
							{"type": "image_url", "image_url": map[string]any{"url": redPNG}},
						},
					}},
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if tc.expectUnsupported {
					if r.StatusCode < 400 || r.StatusCode >= 500 {
						t.Errorf("[%s] expected clean 4xx for image on text-only model, got %d: %s", tc.name, r.StatusCode, truncateForLog(string(b), 300))
					} else {
						t.Logf("[%s] unsupported vision cleanly rejected with %d (latency=%s)", tc.name, r.StatusCode, time.Since(t0).Round(time.Millisecond))
					}
					return
				}
				if r.StatusCode != http.StatusOK {
					t.Fatalf("[%s] vision request failed: status=%d body=%s", tc.name, r.StatusCode, truncateForLog(string(b), 400))
				}
				if !strings.Contains(string(b), `"choices"`) {
					t.Errorf("[%s] vision response missing choices: %s", tc.name, truncateForLog(string(b), 300))
				}
				t.Logf("[%s] vision OK (latency=%s, cost=%s)", tc.name, time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[%s] expected spend_logs > 0", tc.name)
				}
			})
		}
	})

	t.Run("Embeddings", func(t *testing.T) {
		embTargets := []struct {
			name, provider, globalID, model string
			inMicros                        int64
		}{
			{"openai", "openai", "openai/text-embedding-3-small", "text-embedding-3-small", 20000},
			{"gemini", "gemini", "gemini/gemini-embedding-001", "gemini-embedding-001", 150000},
		}
		for _, tc := range embTargets {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				apiKey := keys[tc.provider]
				if apiKey == "" {
					t.Skipf("%s key not configured", tc.provider)
				}
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "emb-"+tc.name, tc.provider, tc.globalID, tc.model, tc.inMicros, 0, apiKey)
				// Single and batch embeddings.
				for _, tcIn := range []struct {
					label string
					input any
					wantN int
				}{
					{"single", "GoRoute AI Gateway embedding probe", 1},
					{"batch", []string{"first embedding text", "second embedding text"}, 2},
				} {
					t0 := time.Now()
					r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/embeddings", map[string]any{
						"model": alias,
						"input": tcIn.input,
					}, map[string]string{"Authorization": "Bearer " + rawKey})
					if r.StatusCode != http.StatusOK {
						t.Fatalf("[%s/%s] embeddings failed: status=%d body=%s", tc.name, tcIn.label, r.StatusCode, truncateForLog(string(b), 400))
					}
					var resp struct {
						Data []struct {
							Embedding []float64 `json:"embedding"`
						} `json:"data"`
					}
					if err := json.Unmarshal(b, &resp); err != nil || len(resp.Data) != tcIn.wantN || len(resp.Data[0].Embedding) == 0 {
						t.Fatalf("[%s/%s] unexpected embeddings payload: err=%v count=%d body=%s", tc.name, tcIn.label, err, len(resp.Data), truncateForLog(string(b), 300))
					}
					t.Logf("[%s/%s] embeddings OK (vectors=%d, dims=%d, latency=%s, cost=%s)",
						tc.name, tcIn.label, len(resp.Data), len(resp.Data[0].Embedding), time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"))
				}
				// Verify spend_logs rows record modality='embedding'.
				deadline := time.Now().Add(12 * time.Second)
				embRows := 0
				for time.Now().Before(deadline) {
					out := strings.TrimSpace(psqlExec(t, fmt.Sprintf(
						"SELECT COUNT(*) FROM spend_logs WHERE org_id='%s' AND modality='embedding';",
						strings.ReplaceAll(orgID, "'", "''"),
					)))
					embRows, _ = strconv.Atoi(out)
					if embRows >= 2 {
						break
					}
					time.Sleep(250 * time.Millisecond)
				}
				if embRows < 2 {
					t.Errorf("[%s] expected >=2 spend_logs rows with modality='embedding', got %d", tc.name, embRows)
				} else {
					t.Logf("[%s] verified %d durable spend_logs rows with modality='embedding'", tc.name, embRows)
				}
			})
		}
	})

	t.Run("NativeEndpoints", func(t *testing.T) {
		// 1. OpenAI native /v1/responses (sync and stream) and /openai/v1/responses.
		if apiKey := keys["openai"]; apiKey != "" {
			t.Run("openai_responses", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "nat-oai", "openai", "openai/gpt-4o-mini", "gpt-4o-mini", 150000, 600000, apiKey)
				for _, path := range []string{"/v1/responses", "/openai/v1/responses"} {
					t0 := time.Now()
					r, b := doReq(t, client, http.MethodPost, prodLBBase+path, map[string]any{
						"model":             alias,
						"input":             "Reply with exactly OK",
						"max_output_tokens": 16,
					}, map[string]string{"Authorization": "Bearer " + rawKey})
					if r.StatusCode != http.StatusOK {
						t.Fatalf("[openai %s] failed: status=%d body=%s", path, r.StatusCode, truncateForLog(string(b), 400))
					}
					if !strings.Contains(string(b), `"output"`) {
						t.Errorf("[openai %s] response missing output field: %s", path, truncateForLog(string(b), 300))
					}
					t.Logf("[openai %s] sync OK (latency=%s, cost=%s)", path, time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"))
				}
				// Streaming /v1/responses.
				tStream := time.Now()
				sr, sb := doReq(t, client, http.MethodPost, prodLBBase+"/v1/responses", map[string]any{
					"model":             alias,
					"input":             "Reply with exactly OK",
					"max_output_tokens": 16,
					"stream":            true,
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if sr.StatusCode != http.StatusOK || !strings.Contains(string(sb), "response.") {
					t.Fatalf("[openai /v1/responses stream] failed: status=%d body=%s", sr.StatusCode, truncateForLog(string(sb), 400))
				}
				t.Logf("[openai /v1/responses stream] OK (latency=%s, bytes=%d)", time.Since(tStream).Round(time.Millisecond), len(sb))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[openai responses] expected spend_logs > 0")
				}
			})
		}

		// 2. Anthropic native /v1/messages, /anthropic/v1/messages, and count_tokens.
		if apiKey := keys["anthropic"]; apiKey != "" {
			t.Run("anthropic_messages_and_count_tokens", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "nat-ant", "anthropic", "anthropic/claude-haiku-4-5-20251001", "claude-haiku-4-5-20251001", 800000, 4000000, apiKey)
				hdrs := map[string]string{"Authorization": "Bearer " + rawKey, "anthropic-version": "2023-06-01"}
				for _, path := range []string{"/v1/messages", "/anthropic/v1/messages"} {
					t0 := time.Now()
					r, b := doReq(t, client, http.MethodPost, prodLBBase+path, map[string]any{
						"model":      alias,
						"max_tokens": 16,
						"messages":   []map[string]any{{"role": "user", "content": "Reply with exactly OK"}},
					}, hdrs)
					if r.StatusCode != http.StatusOK {
						t.Fatalf("[anthropic %s] failed: status=%d body=%s", path, r.StatusCode, truncateForLog(string(b), 400))
					}
					if !strings.Contains(string(b), `"content"`) || !strings.Contains(string(b), `"usage"`) {
						t.Errorf("[anthropic %s] missing content/usage: %s", path, truncateForLog(string(b), 300))
					}
					t.Logf("[anthropic %s] OK (latency=%s, cost=%s)", path, time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"))
				}
				for _, path := range []string{"/v1/messages/count_tokens", "/anthropic/v1/messages/count_tokens"} {
					r, b := doReq(t, client, http.MethodPost, prodLBBase+path, map[string]any{
						"model":    alias,
						"messages": []map[string]any{{"role": "user", "content": "Count the tokens in this sentence."}},
					}, hdrs)
					if r.StatusCode != http.StatusOK {
						t.Fatalf("[anthropic %s] failed: status=%d body=%s", path, r.StatusCode, truncateForLog(string(b), 400))
					}
					var ct struct {
						InputTokens int `json:"input_tokens"`
					}
					if err := json.Unmarshal(b, &ct); err != nil || ct.InputTokens <= 0 {
						t.Errorf("[anthropic %s] expected input_tokens > 0, got %s", path, string(b))
					} else {
						t.Logf("[anthropic %s] OK (input_tokens=%d)", path, ct.InputTokens)
					}
				}
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[anthropic native] expected spend_logs > 0")
				}
			})
		}

		// 3. Gemini via /v1/responses and /v1/tokenize.
		if apiKey := keys["gemini"]; apiKey != "" {
			t.Run("gemini_responses_and_tokenize", func(t *testing.T) {
				orgID, alias, rawKey := setupLiveMatrixProvider(t, client, "nat-gem", "gemini", "gemini/gemini-2.5-flash", "gemini-2.5-flash", 300000, 2500000, apiKey)
				t0 := time.Now()
				r, b := doReq(t, client, http.MethodPost, prodLBBase+"/v1/responses", map[string]any{
					"model":             alias,
					"input":             "Reply with exactly OK",
					"max_output_tokens": 16,
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if r.StatusCode != http.StatusOK || !strings.Contains(string(b), `"output"`) {
					t.Fatalf("[gemini /v1/responses] failed: status=%d body=%s", r.StatusCode, truncateForLog(string(b), 400))
				}
				t.Logf("[gemini /v1/responses] OK (latency=%s, cost=%s)", time.Since(t0).Round(time.Millisecond), r.Header.Get("X-Gateway-Cost-Micros"))

				rt, bt := doReq(t, client, http.MethodPost, prodLBBase+"/v1/tokenize", map[string]any{
					"model":  alias,
					"prompt": "Count tokens for Gemini through GoRoute.",
				}, map[string]string{"Authorization": "Bearer " + rawKey})
				if rt.StatusCode != http.StatusOK || !strings.Contains(string(bt), `"total_tokens"`) {
					t.Fatalf("[gemini /v1/tokenize] failed: status=%d body=%s", rt.StatusCode, truncateForLog(string(bt), 300))
				}
				t.Logf("[gemini /v1/tokenize] OK (body=%s)", strings.TrimSpace(string(bt)))
				if got := waitForSpendSum(t, orgID, 1, 10*time.Second); got < 1 {
					t.Errorf("[gemini responses] expected spend_logs > 0")
				}
			})
		}
	})
}
