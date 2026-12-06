package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/files"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

func (s *GatewayServer) newFilesService() *files.Service {
	var maxConcurrent int
	if s.cfg != nil {
		maxConcurrent = s.cfg.Server.MaxConcurrentFileUploads
	}
	return files.NewService(s.repo, files.Config{
		StorageDirFunc: func() string {
			if s == nil || s.cfg == nil {
				return ""
			}
			return s.cfg.Server.FileStorageDir
		},
		MaxBytesPerOrgFunc: func() int64 {
			if s == nil || s.cfg == nil {
				return 0
			}
			return s.cfg.Server.MaxFileStorageBytesPerOrg
		},
		MaxConcurrentUploads: maxConcurrent,
		UploadSem:            s.uploadSem,
	})
}

func (s *GatewayServer) filesService() *files.Service {
	if s == nil {
		return nil
	}
	if s.filesSvc != nil {
		return s.filesSvc
	}
	return s.newFilesService()
}

func (s *GatewayServer) fileStorageDir() string {
	return s.filesService().StorageDir()
}

// handleUploadFile serves `POST /v1/files` and `POST /files`.
func (s *GatewayServer) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	svc := s.filesService()
	releaseSlot, err := svc.AcquireUploadSlot()
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	defer releaseSlot()

	if r.ContentLength > files.MaxUploadBytes {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "file_too_large",
			Message:    fmt.Sprintf("File exceeds maximum upload limit of %d bytes", files.MaxUploadBytes),
		})
		return
	}

	reservedBytes, err := svc.ReserveOrgUploadBytes(r.Context(), idCtx.OrgID, r.ContentLength)
	if err != nil {
		writeFileQuotaError(w, r, err, "Failed to verify organization file storage quota")
		return
	}
	defer svc.ReleaseOrgUploadBytes(idCtx.OrgID, reservedBytes)

	r.Body = http.MaxBytesReader(w, r.Body, files.MaxUploadBytes)
	//nolint:gosec // G120: request body is explicitly bounded by http.MaxBytesReader above.
	if err := r.ParseMultipartForm(files.MaxMultipartMemoryBytes); err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_multipart",
			Message:    "Failed to parse multipart form: " + err.Error(),
		})
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "missing_file",
			Message:    "file is required in 'file' form field",
		})
		return
	}
	defer func() { _ = file.Close() }()

	purpose := strings.TrimSpace(r.FormValue("purpose"))
	if purpose == "" {
		purpose = "batch"
	}
	logger.SetInferenceMeta(r.Context(), logger.InferenceMeta{
		Provider: "files",
		Model:    purpose,
	})

	fileRecord, err := svc.StoreUploadedFile(r.Context(), files.UploadInput{
		Identity:      idCtx,
		Filename:      header.Filename,
		Purpose:       purpose,
		Size:          header.Size,
		ReservedBytes: reservedBytes,
		Reader:        file,
	})
	if err != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		if errors.Is(err, files.ErrStorageQuotaExceeded) {
			writeFileQuotaError(w, r, err, "Failed to verify organization file storage quota")
			return
		}
		writeInternalServerError(w, r, "db_error", "Failed to store file metadata", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(fileRecord)
}

func writeFileQuotaError(w http.ResponseWriter, r *http.Request, err error, fallbackMsg string) {
	if errors.Is(err, files.ErrStorageQuotaExceeded) {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "storage_quota_exceeded",
			Message:    err.Error(),
		})
		return
	}
	writeInternalServerError(w, r, "db_error", fallbackMsg, err)
}

// handleListFiles serves `GET /v1/files` and `GET /files`.
func (s *GatewayServer) handleListFiles(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	purpose := r.URL.Query().Get("purpose")
	items, err := s.filesService().List(r.Context(), idCtx.OrgID, purpose)
	if err != nil {
		writeInternalServerError(w, r, "db_error", "Failed to list files", err)
		return
	}

	page, total, limit, offset, ok := applyListPagination(w, r, items)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		listFieldData:   page,
		listFieldObject: "list",
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}

// handleGetFile serves `GET /v1/files/{file_id}` and `GET /files/{file_id}`.
func (s *GatewayServer) handleGetFile(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	fileID := chi.URLParam(r, "file_id")
	f, err := s.filesService().Get(r.Context(), idCtx.OrgID, fileID)
	if err != nil {
		httpx.WriteHTTPError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(f)
}

// handleGetFileContent serves `GET /v1/files/{file_id}/content` and `GET /files/{file_id}/content`.
func (s *GatewayServer) handleGetFileContent(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	fileID := chi.URLParam(r, "file_id")
	f, diskFile, err := s.filesService().OpenContent(r.Context(), idCtx.OrgID, fileID)
	if err != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		writeInternalServerError(w, r, "read_error", "Failed to read file from storage", err)
		return
	}
	defer func() { _ = diskFile.Close() }()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", f.Filename))
	_, _ = io.Copy(w, diskFile)
}

// handleDeleteFile serves `DELETE /v1/files/{file_id}` and `DELETE /files/{file_id}`.
func (s *GatewayServer) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	idCtx := auth.IdentityFromContext(r.Context())
	if idCtx == nil {
		httpx.WriteHTTPError(w, &domain.GatewayError{
			StatusCode: http.StatusUnauthorized,
			Type:       domain.ErrorTypeAuthentication,
			Code:       "unauthenticated",
			Message:    "Missing virtual key identity context",
		})
		return
	}

	fileID := chi.URLParam(r, "file_id")
	if err := s.filesService().Delete(r.Context(), idCtx.OrgID, fileID); err != nil {
		if gwErr, ok := errors.AsType[*domain.GatewayError](err); ok {
			httpx.WriteHTTPError(w, gwErr)
			return
		}
		writeInternalServerError(w, r, "db_error", "Failed to delete file metadata", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":      fileID,
		"object":  "file",
		"deleted": true,
	})
}
