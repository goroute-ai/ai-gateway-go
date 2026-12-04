package config

import (
	"strings"
	"testing"
	"time"
)

func TestBatchStorageValidation_MultiReplicaLocalStorageRejected(t *testing.T) {
	cfg := Default()
	cfg.Server.Environment = "production"
	cfg.Storage.Mode = "postgres"
	cfg.Batch.DurableWorkers = true
	cfg.Server.FileStorageDir = ""

	if err := cfg.validateBatch(); err == nil || !strings.Contains(err.Error(), "shared RWX storage") {
		t.Fatalf("expected shared storage rejection, got %v", err)
	}

	cfg.Batch.AllowLocalStorageMultiReplica = true
	if err := cfg.validateBatch(); err != nil {
		t.Fatalf("expected explicit single-replica override to pass, got %v", err)
	}

	cfg.Batch.AllowLocalStorageMultiReplica = false
	cfg.Server.FileStorageDir = "/mnt/shared/goroute-files"
	if err := cfg.validateBatch(); err != nil {
		t.Fatalf("expected shared storage path to pass, got %v", err)
	}
}

func TestBatchConfigDefaultsAndBounds(t *testing.T) {
	cfg := Default()
	cfg.Server.Environment = "test"
	cfg.Batch.WorkerCount = 0
	cfg.Batch.MaxConcurrentPerOrg = 0
	cfg.Batch.LeaseDuration = 0
	cfg.Batch.MaxOutputBytes = 0
	if err := cfg.validateBatch(); err != nil {
		t.Fatalf("validateBatch: %v", err)
	}
	if cfg.Batch.WorkerCount != 4 || cfg.Batch.MaxConcurrentPerOrg != 2 {
		t.Fatalf("unexpected defaults: %+v", cfg.Batch)
	}
	if cfg.Batch.LeaseDuration != 60*time.Second || cfg.Batch.MaxOutputBytes != 128<<20 {
		t.Fatalf("unexpected time/byte defaults: %+v", cfg.Batch)
	}
}
