package gateway

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"strings"
)

const (
	defaultDemoEmbeddingDims = 8
	maxDemoEmbeddingDims     = 2048
)

func clampDemoEmbeddingDims(dims int) int {
	if dims <= 0 {
		return defaultDemoEmbeddingDims
	}
	if dims > maxDemoEmbeddingDims {
		return maxDemoEmbeddingDims
	}
	return dims
}

// deterministicDemoEmbedding returns a reproducible, L2-normalized unit vector
// derived from text via SHA-256 counter blocks so identical inputs produce identical
// vectors and distinct inputs produce distinct vectors for offline RAG and cache tests.
func deterministicDemoEmbedding(text string, dims int) []float64 {
	n := clampDemoEmbeddingDims(dims)
	vec := make([]float64, n)

	var sumSq float64
	var blockBuf [4]byte
	for i := 0; i < n; {
		h := sha256.New()
		_, _ = h.Write([]byte(text))
		binary.BigEndian.PutUint32(blockBuf[:], uint32(i/8))
		_, _ = h.Write(blockBuf[:])
		sum := h.Sum(nil)

		for offset := 0; offset+4 <= len(sum) && i < n; offset += 4 {
			raw := binary.BigEndian.Uint32(sum[offset : offset+4])
			// Map uint32 uniformly onto [-1.0, 1.0].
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

func extractDemoEmbeddingInputs(raw json.RawMessage) []string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return []string{""}
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return []string{single}
	}
	var batch []string
	if json.Unmarshal(raw, &batch) == nil && len(batch) > 0 {
		return batch
	}
	return []string{trimmed}
}

func serveOpenAIDemoEmbeddings(w http.ResponseWriter, r *http.Request, defaultModel string) {
	var req struct {
		Model      string          `json:"model"`
		Input      json.RawMessage `json:"input"`
		Dimensions int             `json:"dimensions"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	inputs := extractDemoEmbeddingInputs(req.Input)
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = defaultModel
	}
	if model == "" {
		model = "text-embedding-3-small"
	}

	data := make([]map[string]any, 0, len(inputs))
	totalTokens := 0
	for idx, text := range inputs {
		data = append(data, map[string]any{
			"object":    "embedding",
			"index":     idx,
			"embedding": deterministicDemoEmbedding(text, req.Dimensions),
		})
		tokens := len(strings.Fields(text))
		if tokens == 0 {
			tokens = 1
		}
		totalTokens += tokens
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   data,
		"model":  model,
		"usage": map[string]int{
			"prompt_tokens": totalTokens,
			"total_tokens":  totalTokens,
		},
	})
}

type geminiDemoEmbedReq struct {
	Content struct {
		Parts []struct {
			Text string `json:"text"`
		} `json:"parts"`
	} `json:"content"`
	OutputDimensionality int `json:"outputDimensionality"`
}

func (g geminiDemoEmbedReq) combinedText() string {
	if len(g.Content.Parts) == 0 {
		return ""
	}
	var sb strings.Builder
	for i, p := range g.Content.Parts {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(p.Text)
	}
	return sb.String()
}

func serveGeminiDemoEmbedContent(w http.ResponseWriter, r *http.Request) {
	var req geminiDemoEmbedReq
	_ = json.NewDecoder(r.Body).Decode(&req)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"embedding": map[string]any{
			"values": deterministicDemoEmbedding(req.combinedText(), req.OutputDimensionality),
		},
	})
}

func serveGeminiDemoBatchEmbedContents(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Requests []geminiDemoEmbedReq `json:"requests"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	embeddings := make([]map[string]any, 0, len(req.Requests))
	for _, item := range req.Requests {
		embeddings = append(embeddings, map[string]any{
			"values": deterministicDemoEmbedding(item.combinedText(), item.OutputDimensionality),
		})
	}
	if len(embeddings) == 0 {
		embeddings = append(embeddings, map[string]any{
			"values": deterministicDemoEmbedding("", 0),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"embeddings": embeddings,
	})
}
