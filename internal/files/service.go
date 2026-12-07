package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

const (
	// MaxUploadBytes bounds the maximum allowed single file upload size (512 MiB).
	MaxUploadBytes int64 = 512 * 1024 * 1024
	// MaxMultipartMemoryBytes bounds the in-memory multipart parsing buffer (32 MiB).
	MaxMultipartMemoryBytes int64 = 32 * 1024 * 1024
	// storageDirPerm restricts the file storage directory to the gateway owner.
	storageDirPerm os.FileMode = 0o700
	// storedFilePerm restricts stored files to owner read/write.
	storedFilePerm os.FileMode = 0o600
	// activeBatchCheckLimit caps the batch lookup used to guard against deleting active inputs.
	activeBatchCheckLimit = 1000
)

// ErrStorageQuotaExceeded indicates that an organization's file storage quota would be exceeded.
var ErrStorageQuotaExceeded = errors.New("organization file storage quota exceeded")

// ErrInvalidStoragePath indicates that a file's storage path failed containment validation.
var ErrInvalidStoragePath = errors.New("invalid file storage path")

// Config controls directory resolution, storage quotas, and upload concurrency limits.
type Config struct {
	// StorageDir sets a static file storage directory.
	StorageDir string
	// StorageDirFunc optionally resolves the configured storage directory dynamically.
	StorageDirFunc func() string
	// MaxBytesPerOrg caps persisted plus in-flight file bytes per organization (0 = unlimited).
	MaxBytesPerOrg int64
	// MaxBytesPerOrgFunc optionally resolves the per-org byte cap dynamically.
	MaxBytesPerOrgFunc func() int64
	// MaxConcurrentUploads limits simultaneous file uploads (0 = unlimited).
	MaxConcurrentUploads int
	// UploadSem optionally supplies a shared concurrency semaphore channel.
	UploadSem chan struct{}
}

// UploadInput carries validated multipart upload metadata and content stream.
type UploadInput struct {
	Identity      *domain.IdentityContext
	Filename      string
	Purpose       string
	Size          int64
	ReservedBytes int64
	Reader        io.Reader
}

// Service manages tenant-scoped files on local disk and metadata in Store.
// Service is safe for concurrent use.
type Service struct {
	store     Store
	cfg       Config
	uploadSem chan struct{}

	inFlightMu sync.Mutex
	inFlight   map[string]int64
}

// NewService constructs a file Service backed by store and cfg.
func NewService(store Store, cfg Config) *Service {
	sem := cfg.UploadSem
	if sem == nil && cfg.MaxConcurrentUploads > 0 {
		sem = make(chan struct{}, cfg.MaxConcurrentUploads)
	}
	return &Service{
		store:     store,
		cfg:       cfg,
		uploadSem: sem,
		inFlight:  make(map[string]int64),
	}
}

// UploadSem returns the underlying upload concurrency semaphore, or nil if unbounded.
func (s *Service) UploadSem() chan struct{} {
	if s == nil {
		return nil
	}
	return s.uploadSem
}

// StorageDir resolves the configured storage directory (falling back to
// GATEWAY_FILE_STORAGE_DIR, GOROUTE_FILES_DIR, and os.TempDir()/goroute-files)
// and ensures it exists with 0700 permissions.
func (s *Service) StorageDir() string {
	var dir string
	if s != nil {
		if s.cfg.StorageDirFunc != nil {
			dir = strings.TrimSpace(s.cfg.StorageDirFunc())
		} else {
			dir = strings.TrimSpace(s.cfg.StorageDir)
		}
	}
	return ResolveStorageDir(dir)
}

// ResolveStorageDir resolves a storage directory with environment fallbacks and
// ensures it exists with 0700 permissions.
func ResolveStorageDir(configured string) string {
	dir := strings.TrimSpace(configured)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv("GATEWAY_FILE_STORAGE_DIR"))
	}
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv("GOROUTE_FILES_DIR"))
	}
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "goroute-files")
	}
	dir = filepath.Clean(dir)
	ensureStorageDir(dir)
	return dir
}

func ensureStorageDir(dir string) {
	//nolint:gosec // G703: storage directory is operator-configured via config or env var and restricted to 0700.
	_ = os.MkdirAll(dir, storageDirPerm)
	//nolint:gosec // G703: storage directory is operator-configured via config or env var and restricted to 0700.
	_ = os.Chmod(dir, storageDirPerm)
}

func (s *Service) maxBytesPerOrg() int64 {
	if s == nil {
		return 0
	}
	if s.cfg.MaxBytesPerOrgFunc != nil {
		return s.cfg.MaxBytesPerOrgFunc()
	}
	return s.cfg.MaxBytesPerOrg
}

// AcquireUploadSlot attempts a non-blocking acquire on the upload concurrency semaphore.
// Callers must invoke the returned release function when the upload completes.
func (s *Service) AcquireUploadSlot() (func(), error) {
	if s == nil || s.uploadSem == nil {
		return func() {}, nil
	}
	select {
	case s.uploadSem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-s.uploadSem })
		}, nil
	default:
		return nil, &domain.GatewayError{
			StatusCode: http.StatusTooManyRequests,
			Type:       domain.ErrorTypeRateLimit,
			Code:       "upload_concurrency_limit",
			Message:    "Too many concurrent file uploads; please retry shortly",
		}
	}
}

// ReserveOrgUploadBytes checks and reserves expectedBytes against the
// organization's file storage quota, accounting for both persisted and in-flight uploads.
func (s *Service) ReserveOrgUploadBytes(ctx context.Context, orgID string, expectedBytes int64) (int64, error) {
	maxBytes := s.maxBytesPerOrg()
	if maxBytes <= 0 {
		return 0, nil
	}
	if expectedBytes < 0 {
		expectedBytes = 0
	}

	used, err := s.orgUsedFileBytes(ctx, orgID)
	if err != nil {
		return 0, err
	}

	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if s.inFlight == nil {
		s.inFlight = make(map[string]int64)
	}
	inFlight := s.inFlight[orgID]
	if used+inFlight+expectedBytes > maxBytes {
		return 0, fmt.Errorf("%w (%d / %d bytes)", ErrStorageQuotaExceeded, used+inFlight+expectedBytes, maxBytes)
	}
	if expectedBytes > 0 {
		s.inFlight[orgID] = inFlight + expectedBytes
	}
	return expectedBytes, nil
}

// ReleaseOrgUploadBytes releases previously reserved in-flight upload bytes.
func (s *Service) ReleaseOrgUploadBytes(orgID string, reserved int64) {
	if s == nil || reserved <= 0 {
		return
	}
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if cur := s.inFlight[orgID] - reserved; cur > 0 {
		s.inFlight[orgID] = cur
	} else {
		delete(s.inFlight, orgID)
	}
}

func (s *Service) orgUsedFileBytes(ctx context.Context, orgID string) (int64, error) {
	files, err := s.store.ListFiles(ctx, orgID, "")
	if err != nil {
		return 0, err
	}
	var total int64
	for _, f := range files {
		if f != nil && f.Bytes > 0 {
			total += f.Bytes
		}
	}
	return total, nil
}

// StoreUploadedFile writes the uploaded content stream to isolated disk storage,
// computes its SHA-256 digest, and persists file metadata.
func (s *Service) StoreUploadedFile(ctx context.Context, in UploadInput) (*domain.CanonicalFile, error) {
	if in.Identity == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		}
	}

	// Re-check quota with actual part size when Content-Length was unknown/chunked.
	if in.ReservedBytes == 0 && in.Size > 0 {
		extraReserved, qErr := s.ReserveOrgUploadBytes(ctx, in.Identity.OrgID, in.Size)
		if qErr != nil {
			return nil, qErr
		}
		defer s.ReleaseOrgUploadBytes(in.Identity.OrgID, extraReserved)
	}

	purpose := strings.TrimSpace(in.Purpose)
	if purpose == "" {
		purpose = "batch"
	}

	fileID := "file-" + uuid.NewString()
	dir := s.StorageDir()
	written, contentSHA, storagePath, err := writeFileInDir(dir, fileID, in.Reader)
	if err != nil {
		return nil, err
	}

	fileRecord := &domain.CanonicalFile{
		ID:            fileID,
		OrgID:         in.Identity.OrgID,
		TeamID:        in.Identity.TeamID,
		UserID:        in.Identity.UserID,
		Bytes:         written,
		CreatedAt:     time.Now().UTC(),
		Filename:      in.Filename,
		Purpose:       purpose,
		Status:        "uploaded",
		ContentSHA256: contentSHA,
		StoragePath:   storagePath,
	}

	if err := s.store.CreateFile(ctx, fileRecord); err != nil {
		_ = removeFileInDir(dir, fileID)
		return nil, fmt.Errorf("store file metadata: %w", err)
	}
	return fileRecord, nil
}

func writeFileInDir(dir, fileID string, src io.Reader) (int64, string, string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, "", "", fmt.Errorf("open storage root: %w", err)
	}
	defer func() { _ = root.Close() }()

	dst, err := root.OpenFile(fileID, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, storedFilePerm)
	if err != nil {
		return 0, "", "", fmt.Errorf("create stored file: %w", err)
	}
	defer func() { _ = dst.Close() }()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(dst, hasher), src)
	if err != nil {
		_ = root.Remove(fileID)
		return 0, "", "", fmt.Errorf("write uploaded file: %w", err)
	}
	if err := dst.Sync(); err != nil {
		_ = root.Remove(fileID)
		return 0, "", "", &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "write_error",
			Message:    "Failed to sync uploaded file to storage",
		}
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), filepath.Join(dir, fileID), nil
}

func removeFileInDir(dir, name string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return root.Remove(name)
}

// List returns files belonging to orgID, optionally filtered by purpose.
func (s *Service) List(ctx context.Context, orgID, purpose string) ([]*domain.CanonicalFile, error) {
	return s.store.ListFiles(ctx, orgID, purpose)
}

// Get retrieves file metadata scoped to orgID.
func (s *Service) Get(ctx context.Context, orgID, fileID string) (*domain.CanonicalFile, error) {
	f, err := s.store.GetFile(ctx, orgID, fileID)
	if err != nil || f == nil {
		return nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "file_not_found",
			Message:    fmt.Sprintf("File %s not found or not accessible", fileID),
		}
	}
	return f, nil
}

// OpenContent retrieves file metadata and opens a traversal-checked file handle.
func (s *Service) OpenContent(ctx context.Context, orgID, fileID string) (*domain.CanonicalFile, *os.File, error) {
	f, err := s.store.GetFile(ctx, orgID, fileID)
	if err != nil || f == nil {
		return nil, nil, &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "file_not_found",
			Message:    fmt.Sprintf("File %s not found", fileID),
		}
	}

	diskFile, err := s.OpenStoredFile(f.StoragePath)
	if err != nil {
		return nil, nil, err
	}
	return f, diskFile, nil
}

// OpenStoredFile opens storagePath after verifying that it resides strictly
// within the configured storage directory (preventing path traversal and
// symlink escapes via os.OpenRoot).
func (s *Service) OpenStoredFile(storagePath string) (*os.File, error) {
	dir, rel, err := resolveContainedPath(s.StorageDir(), storagePath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Open(rel)
}

// Delete removes a file's metadata and on-disk content after verifying that no
// active batch references it.
func (s *Service) Delete(ctx context.Context, orgID, fileID string) error {
	f, err := s.store.GetFile(ctx, orgID, fileID)
	if err != nil || f == nil {
		return &domain.GatewayError{
			StatusCode: http.StatusNotFound,
			Type:       domain.ErrorTypeNotFound,
			Code:       "file_not_found",
			Message:    fmt.Sprintf("File %s not found", fileID),
		}
	}

	activeBatches, err := s.store.ListBatches(ctx, orgID, activeBatchCheckLimit)
	if err != nil {
		return &domain.GatewayError{
			StatusCode: http.StatusInternalServerError,
			Type:       domain.ErrorTypeServer,
			Code:       "db_error",
			Message:    "Failed to check file references",
		}
	}
	for _, batch := range activeBatches {
		if batch.InputFileID == fileID && (batch.Status == "validating" || batch.Status == "in_progress") {
			return &domain.GatewayError{
				StatusCode: http.StatusConflict,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "file_in_use",
				Message:    "File is referenced by an active batch",
			}
		}
	}

	if err := s.store.DeleteFile(ctx, orgID, fileID); err != nil {
		return fmt.Errorf("delete file metadata: %w", err)
	}

	if err := s.removeStoredFile(f.StoragePath); err != nil && !os.IsNotExist(err) {
		// Metadata deletion succeeded, so leave the file hidden and let storage
		// reconciliation remove this orphan rather than returning a false failure.
		logger.WarnContext(ctx, "Failed to remove deleted file from storage; orphan left for reconciliation",
			slog.String("file_id", fileID),
			slog.String("error", logger.SanitizeError(err)),
		)
	}
	return nil
}

func (s *Service) removeStoredFile(storagePath string) error {
	dir, rel, err := resolveContainedPath(s.StorageDir(), storagePath)
	if err != nil {
		return err
	}
	return removeFileInDir(dir, rel)
}

// resolveContainedPath validates that target resides strictly inside baseDir
// and returns the cleaned baseDir alongside the relative path for os.OpenRoot.
func resolveContainedPath(baseDir, target string) (string, string, error) {
	if strings.TrimSpace(target) == "" || strings.ContainsRune(target, 0) {
		return "", "", fmt.Errorf("%w: empty or malformed path", ErrInvalidStoragePath)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrInvalidStoragePath, err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrInvalidStoragePath, err)
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrInvalidStoragePath, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%w: path escapes storage root", ErrInvalidStoragePath)
	}
	return absBase, rel, nil
}
