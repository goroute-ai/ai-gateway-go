package batches_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/batches"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOutputWriter_OverflowAndSHA256(t *testing.T) {
	w := batches.NewOutputWriter(bufio.NewWriter(io.Discard), 8)
	require.NoError(t, w.Append([]byte("1234")))
	assert.Equal(t, int64(5), w.BytesWritten())
	assert.NotEmpty(t, w.SHA256())

	err := w.Append([]byte("5678"))
	require.ErrorIs(t, err, batches.ErrOutputLimit)
	require.NoError(t, w.Flush())
}

func TestCloneRoutingHeaders_FiltersToAllowlist(t *testing.T) {
	src := http.Header{
		"X-Gateway-Session-Id": {"sess-1"},
		"X-Gateway-Tag-Env":    {"prod"},
		"Authorization":        {"Bearer secret"},
		"X-Unrelated":          {"drop-me"},
	}
	got := batches.CloneRoutingHeaders(src)
	assert.Equal(t, "sess-1", got.Get("X-Gateway-Session-Id"))
	assert.Equal(t, "prod", got.Get("X-Gateway-Tag-Env"))
	assert.Empty(t, got.Get("Authorization"))
	assert.Empty(t, got.Get("X-Unrelated"))
}

func TestService_EstimateAndProcessBatchJob(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()

	inputPath := filepath.Join(dir, "in.jsonl")
	jsonl := strings.Join([]string{
		`{"custom_id":"ok-1","method":"POST","url":"/v1/chat/completions","body":{"model":"allowed-m","messages":[{"role":"user","content":"hi"}]}}`,
		`{"custom_id":"deny-1","method":"POST","url":"/v1/chat/completions","body":{"model":"blocked-m","messages":[{"role":"user","content":"hi"}]}}`,
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(inputPath, []byte(jsonl), 0o600))
	require.NoError(t, repo.CreateFile(ctx, &domain.CanonicalFile{
		ID:          "file-in-1",
		OrgID:       "org-b1",
		Filename:    "in.jsonl",
		Purpose:     "batch",
		Status:      "uploaded",
		StoragePath: inputPath,
	}))

	svc := batches.NewService(repo, batches.Config{
		DurableWorkers:      true,
		WorkerCount:         1,
		LeaseDuration:       time.Minute,
		MaxConcurrentPerOrg: 2,
		MaxOutputBytes:      1 << 20,
	}, batches.Dependencies{
		StorageDir: func() string { return dir },
		AuthorizeRequestedModel: func(_ context.Context, _ *domain.IdentityContext, model string) error {
			if model == "blocked-m" {
				return errors.New("model denied")
			}
			return nil
		},
		ExecuteChat: func(_ context.Context, _ *domain.IdentityContext, body *domain.CanonicalChatRequest) (*domain.CanonicalChatResponse, *router.ExecutionMeta, error) {
			return &domain.CanonicalChatResponse{
				ID:       "chatcmpl-1",
				Model:    body.Model,
				Provider: domain.ProviderOpenAI,
				Usage:    domain.TokenUsage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10},
			}, nil, nil
		},
	})

	idCtx := &domain.IdentityContext{OrgID: "org-b1", VirtualKeyID: "vk-b1"}
	res, err := svc.Create(ctx, idCtx, batches.CreateRequest{InputFileID: "file-in-1"}, nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "validating", res.Batch.Status)
	assert.Equal(t, "/v1/chat/completions", res.Batch.Endpoint)
	assert.Equal(t, "24h", res.Batch.CompletionWindow)

	claimed, err := repo.ClaimNextBatchJob(ctx, "worker-1", time.Minute, 2)
	require.NoError(t, err)
	require.NotNil(t, claimed)

	svc.Pool().RunJob(ctx, claimed)

	final, err := svc.Get(ctx, idCtx.OrgID, res.Batch.ID)
	require.NoError(t, err)
	assert.Equal(t, "completed", final.Status)
	assert.Equal(t, 2, final.RequestCounts.Total)
	assert.Equal(t, 1, final.RequestCounts.Completed)
	assert.Equal(t, 1, final.RequestCounts.Failed)
	require.NotEmpty(t, final.OutputFileID)

	outFile, err := repo.GetFile(ctx, idCtx.OrgID, final.OutputFileID)
	require.NoError(t, err)
	outBytes, err := os.ReadFile(outFile.StoragePath)
	require.NoError(t, err)
	assert.Contains(t, string(outBytes), `"ok-1"`)
	assert.Contains(t, string(outBytes), `"model_not_permitted"`)

	// Cancelling a completed batch returns 409 Conflict.
	_, err = svc.Cancel(ctx, idCtx, res.Batch.ID)
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusConflict, gwErr.StatusCode)
	assert.Equal(t, "batch_already_terminal", gwErr.Code)
}

func TestWorkerPool_PanicRecoveryIsolatesSingleBatch(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()

	inputPath := filepath.Join(dir, "panic.jsonl")
	require.NoError(t, os.WriteFile(inputPath, []byte(`{"custom_id":"p1","method":"POST","url":"/v1/chat/completions","body":{"model":"m","messages":[{"role":"user","content":"hi"}]}}`+"\n"), 0o600))
	require.NoError(t, repo.CreateFile(ctx, &domain.CanonicalFile{
		ID:          "file-panic",
		OrgID:       "org-p",
		Filename:    "panic.jsonl",
		Purpose:     "batch",
		Status:      "uploaded",
		StoragePath: inputPath,
	}))
	require.NoError(t, repo.CreateBatch(ctx, &domain.CanonicalBatch{
		ID:               "batch-p",
		OrgID:            "org-p",
		InputFileID:      "file-panic",
		Endpoint:         "/v1/chat/completions",
		Status:           "validating",
		CompletionWindow: "24h",
		CreatedAt:        time.Now().UTC(),
	}))
	claimed, err := repo.ClaimNextBatchJob(ctx, "worker-p", time.Minute, 2)
	require.NoError(t, err)
	require.NotNil(t, claimed)

	svc := batches.NewService(repo, batches.Config{
		DurableWorkers: true,
		WorkerCount:    1,
		LeaseDuration:  time.Minute,
	}, batches.Dependencies{
		StorageDir: func() string { return dir },
		AuthorizeRequestedModel: func(_ context.Context, _ *domain.IdentityContext, _ string) error {
			panic("synthetic worker panic")
		},
	})

	svc.Pool().RunJob(ctx, claimed)
	assert.Equal(t, int64(1), svc.Pool().PanicCount())
	assert.Equal(t, int64(0), svc.Pool().ActiveCount())

	final, err := repo.GetBatch(ctx, "org-p", "batch-p")
	require.NoError(t, err)
	assert.Equal(t, "failed", final.Status)
	assert.NotEmpty(t, final.LastError)
	assert.Empty(t, final.LeaseOwner)
}
