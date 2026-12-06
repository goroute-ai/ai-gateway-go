package files_test

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/files"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService_UploadGetOpenDeleteLifecycle(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()
	svc := files.NewService(repo, files.Config{
		StorageDir:           dir,
		MaxBytesPerOrg:       1024,
		MaxConcurrentUploads: 2,
	})

	idCtx := &domain.IdentityContext{
		OrgID:        "org-files-1",
		TeamID:       "team-1",
		UserID:       "user-1",
		VirtualKeyID: "vk-1",
	}

	payload := `{"custom_id":"req-1"}` + "\n"
	rec, err := svc.StoreUploadedFile(ctx, files.UploadInput{
		Identity: idCtx,
		Filename: "batch.jsonl",
		Purpose:  "",
		Size:     int64(len(payload)),
		Reader:   strings.NewReader(payload),
	})
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, "batch", rec.Purpose)
	assert.Equal(t, int64(len(payload)), rec.Bytes)
	assert.True(t, strings.HasPrefix(rec.StoragePath, dir))

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	got, err := svc.Get(ctx, idCtx.OrgID, rec.ID)
	require.NoError(t, err)
	assert.Equal(t, rec.ID, got.ID)

	_, fh, err := svc.OpenContent(ctx, idCtx.OrgID, rec.ID)
	require.NoError(t, err)
	data, err := io.ReadAll(fh)
	require.NoError(t, fh.Close())
	require.NoError(t, err)
	assert.Equal(t, payload, string(data))

	// Cross-tenant isolation.
	_, err = svc.Get(ctx, "org-other", rec.ID)
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusNotFound, gwErr.StatusCode)

	// Delete succeeds when no active batch references the file.
	require.NoError(t, svc.Delete(ctx, idCtx.OrgID, rec.ID))
	_, err = os.Stat(rec.StoragePath)
	assert.True(t, os.IsNotExist(err))
}

func TestService_DeleteRejectsActiveBatchInput(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()
	svc := files.NewService(repo, files.Config{StorageDir: dir})

	idCtx := &domain.IdentityContext{OrgID: "org-files-active"}
	rec, err := svc.StoreUploadedFile(ctx, files.UploadInput{
		Identity: idCtx,
		Filename: "active.jsonl",
		Purpose:  "batch",
		Reader:   strings.NewReader("{}\n"),
	})
	require.NoError(t, err)

	require.NoError(t, repo.CreateBatch(ctx, &domain.CanonicalBatch{
		ID:          "batch-active",
		OrgID:       idCtx.OrgID,
		InputFileID: rec.ID,
		Status:      "in_progress",
	}))

	err = svc.Delete(ctx, idCtx.OrgID, rec.ID)
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusConflict, gwErr.StatusCode)
	assert.Equal(t, "file_in_use", gwErr.Code)
}

func TestService_UploadConcurrencyAndQuotaAccounting(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repo := storage.NewMemoryRepository()
	svc := files.NewService(repo, files.Config{
		StorageDir:           dir,
		MaxBytesPerOrg:       100,
		MaxConcurrentUploads: 1,
	})

	rel, err := svc.AcquireUploadSlot()
	require.NoError(t, err)
	_, err = svc.AcquireUploadSlot()
	var gwErr *domain.GatewayError
	require.ErrorAs(t, err, &gwErr)
	assert.Equal(t, http.StatusTooManyRequests, gwErr.StatusCode)
	assert.Equal(t, "upload_concurrency_limit", gwErr.Code)
	rel()

	// Slot is available again after release.
	rel2, err := svc.AcquireUploadSlot()
	require.NoError(t, err)
	rel2()

	// In-flight byte reservation counts toward org quota.
	reserved, err := svc.ReserveOrgUploadBytes(ctx, "org-q", 70)
	require.NoError(t, err)
	assert.Equal(t, int64(70), reserved)

	_, err = svc.ReserveOrgUploadBytes(ctx, "org-q", 40)
	require.ErrorIs(t, err, files.ErrStorageQuotaExceeded)

	svc.ReleaseOrgUploadBytes("org-q", reserved)
	reserved2, err := svc.ReserveOrgUploadBytes(ctx, "org-q", 40)
	require.NoError(t, err)
	assert.Equal(t, int64(40), reserved2)
	svc.ReleaseOrgUploadBytes("org-q", reserved2)
}

func TestService_PathTraversalGuard(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(outsideFile, []byte("secret"), 0o600))

	repo := storage.NewMemoryRepository()
	svc := files.NewService(repo, files.Config{StorageDir: dir})

	require.NoError(t, repo.CreateFile(ctx, &domain.CanonicalFile{
		ID:          "file-escape",
		OrgID:       "org-sec",
		Filename:    "escape.txt",
		Purpose:     "batch",
		Status:      "uploaded",
		StoragePath: outsideFile,
	}))

	_, _, err := svc.OpenContent(ctx, "org-sec", "file-escape")
	require.Error(t, err)
	assert.True(t, errors.Is(err, files.ErrInvalidStoragePath))

	_, err = svc.OpenStoredFile(filepath.Join(dir, "..", "outside.txt"))
	require.ErrorIs(t, err, files.ErrInvalidStoragePath)
}

func TestResolveStorageDir_Precedence(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	envDir := filepath.Join(t.TempDir(), "env")
	legacyDir := filepath.Join(t.TempDir(), "legacy")

	t.Setenv("GATEWAY_FILE_STORAGE_DIR", envDir)
	t.Setenv("GOROUTE_FILES_DIR", legacyDir)

	assert.Equal(t, cfgDir, files.ResolveStorageDir(cfgDir))
	assert.Equal(t, envDir, files.ResolveStorageDir(""))

	t.Setenv("GATEWAY_FILE_STORAGE_DIR", "")
	assert.Equal(t, legacyDir, files.ResolveStorageDir(""))
}
