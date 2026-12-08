package gateway_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestOpenAIUpstream(t *testing.T, provLabel, modelID, reply string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/embeddings") {
			serveTestOpenAIEmbeddings(w, r, modelID)
			return
		}
		var reqBody struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if reqBody.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_%s\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"GoRoute AI Gateway \"}}]}\n\n", provLabel, modelID)
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"chatcmpl_%s\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"streams SSE tokens.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":16,\"total_tokens\":30}}\n\n", provLabel, modelID)
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl_%s","object":"chat.completion","created":1730000000,"model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":15,"completion_tokens":19,"total_tokens":34}}`, provLabel, modelID, reply)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestAnthropicUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if reqBody.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_test\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-20250514\",\"content\":[],\"usage\":{\"input_tokens\":28,\"output_tokens\":0}}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"GoRoute AI Gateway \"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"streams Anthropic SSE tokens.\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
			_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":16}}\n\n")
			_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-20250514","content":[{"type":"text","text":"Anthropic test response."}],"stop_reason":"end_turn","usage":{"input_tokens":28,"output_tokens":36}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestGeminiUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ":embedContent"):
			serveTestGeminiEmbedContent(w, r)
		case strings.HasSuffix(r.URL.Path, ":batchEmbedContents"):
			serveTestGeminiBatchEmbedContents(w, r)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"responseId":"resp_gem_test","modelVersion":"gemini-2.5-flash","candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"Gemini test response."}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":19,"totalTokenCount":34}}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestFaultUpstream(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":{"message":"simulated upstream status %d","type":"upstream_error"}}`, status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func deterministicTestEmbedding(text string, dims int) []float64 {
	if dims <= 0 {
		dims = 8
	}
	if dims > 2048 {
		dims = 2048
	}
	vec := make([]float64, dims)
	var sumSq float64
	var blockBuf [4]byte
	for i := 0; i < dims; {
		h := sha256.New()
		_, _ = h.Write([]byte(text))
		binary.BigEndian.PutUint32(blockBuf[:], uint32(i/8))
		_, _ = h.Write(blockBuf[:])
		sum := h.Sum(nil)
		for offset := 0; offset+4 <= len(sum) && i < dims; offset += 4 {
			raw := binary.BigEndian.Uint32(sum[offset : offset+4])
			coord := (float64(raw)/float64(math.MaxUint32))*2.0 - 1.0
			vec[i] = coord
			sumSq += coord * coord
			i++
		}
	}
	norm := math.Sqrt(sumSq)
	if norm == 0 {
		vec[0] = 1.0
		return vec
	}
	for i := range vec {
		vec[i] /= norm
	}
	return vec
}

func serveTestOpenAIEmbeddings(w http.ResponseWriter, r *http.Request, defaultModel string) {
	var req struct {
		Model      string          `json:"model"`
		Input      json.RawMessage `json:"input"`
		Dimensions int             `json:"dimensions"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	var inputs []string
	var single string
	if json.Unmarshal(req.Input, &single) == nil {
		inputs = []string{single}
	} else if json.Unmarshal(req.Input, &inputs) != nil || len(inputs) == 0 {
		inputs = []string{strings.TrimSpace(string(req.Input))}
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = defaultModel
	}
	data := make([]map[string]any, 0, len(inputs))
	totalTokens := 0
	for idx, text := range inputs {
		data = append(data, map[string]any{
			"object":    "embedding",
			"index":     idx,
			"embedding": deterministicTestEmbedding(text, req.Dimensions),
		})
		totalTokens += max(1, len(strings.Fields(text)))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   data,
		"model":  model,
		"usage":  map[string]int{"prompt_tokens": totalTokens, "total_tokens": totalTokens},
	})
}

type testGeminiEmbedReq struct {
	Content struct {
		Parts []struct {
			Text string `json:"text"`
		} `json:"parts"`
	} `json:"content"`
	OutputDimensionality int `json:"outputDimensionality"`
}

func (g testGeminiEmbedReq) combinedText() string {
	parts := make([]string, 0, len(g.Content.Parts))
	for _, p := range g.Content.Parts {
		parts = append(parts, p.Text)
	}
	return strings.Join(parts, "\n")
}

func serveTestGeminiEmbedContent(w http.ResponseWriter, r *http.Request) {
	var req testGeminiEmbedReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"embedding": map[string]any{"values": deterministicTestEmbedding(req.combinedText(), req.OutputDimensionality)},
	})
}

func serveTestGeminiBatchEmbedContents(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Requests []testGeminiEmbedReq `json:"requests"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	embeddings := make([]map[string]any, 0, len(req.Requests))
	for _, item := range req.Requests {
		embeddings = append(embeddings, map[string]any{
			"values": deterministicTestEmbedding(item.combinedText(), item.OutputDimensionality),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"embeddings": embeddings})
}
