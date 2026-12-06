package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/httpx"
)

// DefaultListLimit bounds admin and file list responses when the caller does not
// request an explicit page size.
const DefaultListLimit = 100

// MaxListLimit is the largest page size an admin or file list endpoint accepts.
// Larger requested limits are clamped to this value.
const MaxListLimit = 1000

const (
	listFieldData       = "data"
	listFieldObject     = "object"
	listFieldTotal      = "total"
	listFieldLimit      = "limit"
	listFieldOffset     = "offset"
	errMsgOrgIDRequired = "org_id is required"
)

// parseListPagination parses bounded limit/offset query parameters. A missing
// limit defaults to DefaultListLimit, a non-positive or non-numeric limit is
// rejected, and an offset that is negative or non-numeric is rejected. Limits
// above MaxListLimit are clamped rather than rejected so existing clients that
// asked for an excessive page size still receive a bounded response.
func parseListPagination(r *http.Request) (limit, offset int, err error) {
	limit = DefaultListLimit
	if raw := strings.TrimSpace(r.URL.Query().Get(listFieldLimit)); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v <= 0 {
			return 0, 0, errors.New("limit must be a positive integer")
		}
		limit = min(v, MaxListLimit)
	}
	if raw := strings.TrimSpace(r.URL.Query().Get(listFieldOffset)); raw != "" {
		v, parseErr := strconv.Atoi(raw)
		if parseErr != nil || v < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = v
	}
	return limit, offset, nil
}

// writePaginationError reports an invalid limit/offset query value.
func writePaginationError(w http.ResponseWriter, err error) {
	httpx.WriteHTTPError(w, &domain.GatewayError{
		StatusCode: http.StatusBadRequest,
		Type:       domain.ErrorTypeInvalidRequest,
		Code:       "invalid_pagination",
		Message:    err.Error(),
	})
}

// paginateSlice returns the requested page of items and the total item count.
// An offset beyond the slice yields an empty page.
func paginateSlice[T any](items []T, limit, offset int) ([]T, int) {
	total := len(items)
	if offset >= total {
		return []T{}, total
	}
	if offset < 0 {
		offset = 0
	}
	end := min(offset+limit, total)
	return items[offset:end], total
}

// applyListPagination parses and applies limit/offset to a slice, writing a 400
// response and returning ok=false when the query parameters are invalid.
func applyListPagination[T any](w http.ResponseWriter, r *http.Request, items []T) (page []T, total, limit, offset int, ok bool) {
	limit, offset, err := parseListPagination(r)
	if err != nil {
		writePaginationError(w, err)
		return nil, 0, 0, 0, false
	}
	page, total = paginateSlice(items, limit, offset)
	return page, total, limit, offset, true
}

// writePaginatedList writes a standard paginated JSON response envelope.
func writePaginatedList(w http.ResponseWriter, page any, total, limit, offset int) {
	writeJSON(w, http.StatusOK, map[string]any{
		listFieldData:   page,
		listFieldTotal:  total,
		listFieldLimit:  limit,
		listFieldOffset: offset,
	})
}
