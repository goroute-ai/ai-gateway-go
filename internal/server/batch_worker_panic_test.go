package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/batches"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func TestBatchWorker_PanicIsolationMarksOnlyBatchFailed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()

	inputPath := filepath.Join(dir, "input.jsonl")
	if err := os.WriteFile(inputPath, []byte(`{"custom_id":"one","method":"POST","url":"/v1/chat/completions","body":{"model":"m","messages":[{"role":"user","content":"hi"}]}}`+"\n"), 0600); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := repo.CreateFile(ctx, &domain.CanonicalFile{
		ID: "file-input", OrgID: "org-panic", Filename: "input.jsonl", Purpose: "batch",
		Status: "uploaded", StoragePath: inputPath,
	}); err != nil {
		t.Fatalf("create file: %v", err)
	}
	if err := repo.CreateBatch(ctx, &domain.CanonicalBatch{
		ID: "batch-panic", OrgID: "org-panic", InputFileID: "file-input", Endpoint: "/v1/chat/completions",
		Status: "validating", CompletionWindow: "24h", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create batch: %v", err)
	}
	claimed, err := repo.ClaimNextBatchJob(ctx, "worker-panic", time.Minute, 2)
	if err != nil || claimed == nil {
		t.Fatalf("claim batch: %v %v", claimed, err)
	}

	cfg := defaultTestConfig()
	cfg.Server.FileStorageDir = dir
	srv := &GatewayServer{cfg: cfg, serverInfra: serverInfra{repo: repo}}
	srv.batchesSvc = srv.newBatchesService()
	// Force a deterministic panic inside the item loop without crashing the test
	// process; the pool's recover must mark only this batch failed.
	srv.rbac = nil

	srv.batchesSvc.Pool().RunJob(ctx, claimed)

	if got := srv.batchesSvc.Pool().PanicCount(); got != 1 {
		t.Fatalf("expected 1 recovered panic, got %d", got)
	}
	final, err := repo.GetBatch(ctx, "org-panic", "batch-panic")
	if err != nil || final == nil {
		t.Fatalf("get batch: %v", err)
	}
	if final.Status != "failed" {
		t.Fatalf("expected failed batch after panic, got %+v", final)
	}
	if final.LastError == "" {
		t.Fatalf("expected sanitized last_error after panic")
	}
	if final.LeaseOwner != "" {
		t.Fatalf("expected lease released after panic, got %q", final.LeaseOwner)
	}

	// The pool must still be usable for subsequent work.
	if srv.batchesSvc.Pool().ActiveCount() != 0 {
		t.Fatalf("expected no active jobs after panic recovery")
	}
}

func TestBatchOutputWriter_OverflowIsReported(t *testing.T) {
	w := batches.NewOutputWriter(bufio.NewWriter(io.Discard), 8)
	if err := w.Append([]byte("1234")); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if err := w.Append([]byte("5678")); !errors.Is(err, batches.ErrOutputLimit) {
		t.Fatalf("expected output limit error, got %v", err)
	}
}
