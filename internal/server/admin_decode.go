package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
)

type adminStrictJSONContextKey struct{}

// adminStrictJSONModeMiddleware attaches the configured admin_strict_json mode
// ("warn" default, "enforce", or "off") to admin request contexts so all admin
// handlers automatically emit X-Gateway-Warning headers or reject unknown fields.
func adminStrictJSONModeMiddleware(mode string) func(http.Handler) http.Handler {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	if normalized == "" {
		normalized = "warn"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), adminStrictJSONContextKey{}, normalized)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func adminStrictJSONModeFromContext(ctx context.Context) string {
	if ctx != nil {
		if v, ok := ctx.Value(adminStrictJSONContextKey{}).(string); ok && v != "" {
			return v
		}
	}
	return "warn"
}

// decodeAdminJSONStrict decodes an admin JSON request body with DisallowUnknownFields
// enabled, returning a structured *domain.GatewayError (HTTP 400 or 413) with a helpful
// unknown_field suggestion (Levenshtein <= 2) or empty_body message instead of raw EOF.
func decodeAdminJSONStrict(w http.ResponseWriter, r *http.Request, dst any) *domain.GatewayError {
	return decodeAdminJSONStrictInternal(w, r, dst, false)
}

// decodeAdminJSONStrictOptional decodes an optional admin JSON request body with
// DisallowUnknownFields enabled. A nil or whitespace-only body is treated as `{}`
// (returning nil), while malformed JSON, oversized bodies (>2 MiB -> 413), or
// unknown fields return structured *domain.GatewayError responses.
func decodeAdminJSONStrictOptional(w http.ResponseWriter, r *http.Request, dst any) *domain.GatewayError {
	return decodeAdminJSONStrictInternal(w, r, dst, true)
}

func decodeAdminJSONStrictInternal(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) *domain.GatewayError {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "empty_request_body",
			Message:    "request body is required and must be valid JSON",
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		if isMaxBytesError(err) {
			return &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    "Request body exceeds the 2 MiB limit",
			}
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "empty_request_body",
			Message:    "request body is required and must be valid JSON",
		}
	}
	if err := decodeSingleJSONValue(bytes.NewReader(raw), dst, true); err != nil {
		if errors.Is(err, ErrTrailingJSONData) {
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "invalid_json",
				Message:    ErrTrailingJSONData.Error(),
			}
		}
		if field, ok := extractUnknownJSONField(err); ok {
			msg := fmt.Sprintf("unknown field %q", field)
			if suggestion := suggestStructJSONField(dst, field); suggestion != "" {
				msg = fmt.Sprintf("unknown field %q (did you mean %q?)", field, suggestion)
			}
			return &domain.GatewayError{
				StatusCode: http.StatusBadRequest,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "unknown_field",
				Message:    msg,
			}
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		}
	}
	return nil
}

// decodeAdminJSONOptional decodes an optional admin JSON request body honoring the
// active admin_strict_json mode ("warn", "enforce", or "off"). Empty bodies succeed.
func decodeAdminJSONOptional(w http.ResponseWriter, r *http.Request, dst any) *domain.GatewayError {
	mode := adminStrictJSONModeFromContext(r.Context())
	if mode == "enforce" {
		return decodeAdminJSONStrictOptional(w, r, dst)
	}
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		if isMaxBytesError(err) {
			return &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    "Request body exceeds the 2 MiB limit",
			}
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if mode == "warn" {
		checkUnknownFieldsWarning(w, r, raw, dst)
	}
	if err := decodeSingleJSONValue(bytes.NewReader(raw), dst, false); err != nil {
		msg := err.Error()
		if errors.Is(err, ErrTrailingJSONData) {
			msg = ErrTrailingJSONData.Error()
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    msg,
		}
	}
	return nil
}

func decodeAdminJSONWithMode(w http.ResponseWriter, r *http.Request, dst any, mode string) *domain.GatewayError {
	if mode == "enforce" {
		return decodeAdminJSONStrict(w, r, dst)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		if isMaxBytesError(err) {
			return &domain.GatewayError{
				StatusCode: http.StatusRequestEntityTooLarge,
				Type:       domain.ErrorTypeInvalidRequest,
				Code:       "request_body_too_large",
				Message:    "Request body exceeds the 2 MiB limit",
			}
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    err.Error(),
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "empty_request_body",
			Message:    "request body is required and must be valid JSON",
		}
	}
	if mode == "warn" {
		checkUnknownFieldsWarning(w, r, raw, dst)
	}
	if err := decodeSingleJSONValue(bytes.NewReader(raw), dst, false); err != nil {
		msg := err.Error()
		if errors.Is(err, ErrTrailingJSONData) {
			msg = ErrTrailingJSONData.Error()
		}
		return &domain.GatewayError{
			StatusCode: http.StatusBadRequest,
			Type:       domain.ErrorTypeInvalidRequest,
			Code:       "invalid_json",
			Message:    msg,
		}
	}
	return nil
}

const maxUnknownFieldWarnings = 10

var (
	jsonUnmarshalerType = reflect.TypeFor[json.Unmarshaler]()
	jsonRawMessageType  = reflect.TypeFor[json.RawMessage]()
)

func checkUnknownFieldsWarning(w http.ResponseWriter, r *http.Request, raw []byte, dst any) {
	t := reflect.TypeOf(dst)
	if t == nil {
		return
	}
	var unknownPaths []string
	collectUnknownJSONPaths(raw, t, "", &unknownPaths, 0)
	if len(unknownPaths) == 0 {
		return
	}
	sort.Strings(unknownPaths)
	emitCount := len(unknownPaths)
	overflow := 0
	if emitCount > maxUnknownFieldWarnings {
		overflow = emitCount - maxUnknownFieldWarnings
		emitCount = maxUnknownFieldWarnings
	}
	for _, p := range unknownPaths[:emitCount] {
		w.Header().Add("X-Gateway-Warning", "unknown_field:"+p)
		logger.WarnContext(r.Context(), "Admin request contained unknown JSON field",
			slog.String("component", "admin_api"),
			slog.String("path", r.URL.Path),
			slog.String("field", p),
		)
	}
	if overflow > 0 {
		w.Header().Add("X-Gateway-Warning", fmt.Sprintf("unknown_field:...+%d more", overflow))
	}
}

func implementsJSONUnmarshaler(t reflect.Type) bool {
	if t == nil {
		return false
	}
	if t == jsonRawMessageType {
		return true
	}
	if t.Implements(jsonUnmarshalerType) {
		return true
	}
	if t.Kind() != reflect.Pointer && reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
		return true
	}
	return false
}

func collectUnknownJSONPaths(raw json.RawMessage, t reflect.Type, prefix string, out *[]string, depth int) {
	if depth > 16 || len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || t == nil {
		return
	}
	for t.Kind() == reflect.Pointer {
		if implementsJSONUnmarshaler(t) {
			return
		}
		t = t.Elem()
	}
	if implementsJSONUnmarshaler(t) || t.Kind() == reflect.Interface {
		return
	}

	switch t.Kind() {
	case reflect.Struct:
		var rawObj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawObj); err != nil || len(rawObj) == 0 {
			return
		}
		fieldTypes := structJSONFieldTypes(t)
		for k, v := range rawObj {
			childPath := k
			if prefix != "" {
				childPath = prefix + "." + k
			}
			ft, ok := fieldTypes[k]
			if !ok {
				*out = append(*out, childPath)
				continue
			}
			collectUnknownJSONPaths(v, ft, childPath, out, depth+1)
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return // []byte base64 string
		}
		var rawArr []json.RawMessage
		if err := json.Unmarshal(raw, &rawArr); err != nil || len(rawArr) == 0 {
			return
		}
		for i, elem := range rawArr {
			childPath := "[" + strconv.Itoa(i) + "]"
			if prefix != "" {
				childPath = prefix + childPath
			}
			collectUnknownJSONPaths(elem, t.Elem(), childPath, out, depth+1)
		}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawMap); err != nil || len(rawMap) == 0 {
			return
		}
		for k, v := range rawMap {
			childPath := k
			if prefix != "" {
				childPath = prefix + "." + k
			}
			collectUnknownJSONPaths(v, t.Elem(), childPath, out, depth+1)
		}
	}
}

func structJSONFieldTypes(t reflect.Type) map[string]reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	fields := make(map[string]reflect.Type, t.NumField())
	collectStructJSONFieldTypes(t, fields, make(map[reflect.Type]bool))
	return fields
}

func collectStructJSONFieldTypes(t reflect.Type, fields map[string]reflect.Type, visited map[reflect.Type]bool) {
	if visited[t] {
		return
	}
	visited[t] = true
	for f := range t.Fields() {
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructJSONFieldTypes(ft, fields, visited)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields[name] = f.Type
	}
}

func extractUnknownJSONField(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	const prefix = "json: unknown field "
	_, after, ok := strings.Cut(err.Error(), prefix)
	if !ok {
		return "", false
	}
	rest := strings.TrimSpace(after)
	return strings.Trim(rest, `"`), true
}

func structJSONFieldSet(dst any) map[string]struct{} {
	t := reflect.TypeOf(dst)
	if t == nil {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	fields := make(map[string]struct{}, t.NumField())
	collectStructJSONFields(t, fields, make(map[reflect.Type]bool))
	return fields
}

func collectStructJSONFields(t reflect.Type, fields map[string]struct{}, visited map[reflect.Type]bool) {
	if visited[t] {
		return
	}
	visited[t] = true
	for f := range t.Fields() {
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructJSONFields(ft, fields, visited)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields[name] = struct{}{}
	}
}

func suggestStructJSONField(dst any, unknown string) string {
	known := structJSONFieldSet(dst)
	if len(known) == 0 {
		return ""
	}
	best := ""
	bestDist := 3 // only suggest when Levenshtein distance <= 2
	uLower := strings.ToLower(unknown)
	for candidate := range known {
		d := levenshteinDistance(uLower, strings.ToLower(candidate))
		if d < bestDist {
			bestDist = d
			best = candidate
		}
	}
	return best
}

func levenshteinDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			curr[j] = min(del, min(ins, sub))
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}

// emptySliceIfNil guarantees JSON array serialization as [] instead of null for list endpoints.
func emptySliceIfNil[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
