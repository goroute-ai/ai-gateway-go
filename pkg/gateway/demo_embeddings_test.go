package gateway_test

import (
	"context"
	"math"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/pkg/gateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDemoEmbeddingMocks_BatchAwareAndDeterministic(t *testing.T) {
	// Ensure no real provider credentials bypass demo mocks in this test.
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")

	gw, err := gateway.New(
		gateway.WithSilentLogs(),
		gateway.WithDemoMocksIfEnvMissing(),
		gateway.WithModelList(
			gateway.ModelEntry{
				ModelName: "embed-openai",
				Model:     "openai/text-embedding-3-small",
			},
			gateway.ModelEntry{
				ModelName: "embed-gemini",
				Model:     "gemini/gemini-embedding-001",
			},
		),
	)
	require.NoError(t, err)
	defer gw.Close()

	ctx := context.Background()
	docs := []string{
		"GoRoute routes inference across providers with failover.",
		"Semantic caching reuses responses based on cosine similarity.",
		"Guardrails redact secrets and PII in JSON tool payloads.",
	}

	for _, alias := range []string{"embed-openai", "embed-gemini"} {
		t.Run(alias, func(t *testing.T) {
			// Single-input embedding
			single, err := gw.CreateEmbedding(ctx, gateway.EmbeddingRequest{
				Model: alias,
				Input: []string{docs[0]},
			})
			require.NoError(t, err)
			require.Len(t, single.Data, 1)
			assert.Equal(t, 0, single.Data[0].Index)
			assertUnitNorm(t, single.Data[0].Embedding)

			// Multi-input batch embedding (OpenAI /embeddings batch + Gemini :batchEmbedContents)
			batch, err := gw.CreateEmbedding(ctx, gateway.EmbeddingRequest{
				Model: alias,
				Input: docs,
			})
			require.NoError(t, err)
			require.Len(t, batch.Data, len(docs))

			for i, item := range batch.Data {
				assert.Equal(t, i, item.Index)
				assertUnitNorm(t, item.Embedding)
			}

			// Deterministic: single[0] matches batch[0]
			assert.Equal(t, single.Data[0].Embedding, batch.Data[0].Embedding)

			// Distinct inputs produce distinct vectors (cosine similarity < 0.999)
			sim01 := cosineSimilarity(batch.Data[0].Embedding, batch.Data[1].Embedding)
			sim12 := cosineSimilarity(batch.Data[1].Embedding, batch.Data[2].Embedding)
			assert.Less(t, sim01, 0.999, "distinct inputs must not collapse to identical vectors")
			assert.Less(t, sim12, 0.999, "distinct inputs must not collapse to identical vectors")

			// Requested custom dimensions are respected
			dims := 32
			customDim, err := gw.CreateEmbedding(ctx, gateway.EmbeddingRequest{
				Model:      alias,
				Input:      docs[:2],
				Dimensions: &dims,
			})
			require.NoError(t, err)
			require.Len(t, customDim.Data, 2)
			assert.Len(t, customDim.Data[0].Embedding, dims)
			assert.Len(t, customDim.Data[1].Embedding, dims)
			assertUnitNorm(t, customDim.Data[0].Embedding)
		})
	}
}

func assertUnitNorm(t *testing.T, vec []float64) {
	t.Helper()
	require.NotEmpty(t, vec)
	var sumSq float64
	for _, v := range vec {
		sumSq += v * v
	}
	assert.InDelta(t, 1.0, math.Sqrt(sumSq), 1e-9, "embedding vector should be L2-normalized")
}

func cosineSimilarity(a, b []float64) float64 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var dot, normA, normB float64
	for i := range a {
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}
