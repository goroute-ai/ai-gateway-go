package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type decodeFixture struct {
	Killed bool `json:"killed"`
}

func TestDecodeSingleJSONValueRejectsTrailingData(t *testing.T) {
	var dst decodeFixture
	err := decodeSingleJSONValue(strings.NewReader(`{"killed":false}{"killed":true}`), &dst, false)
	if !errors.Is(err, ErrTrailingJSONData) {
		t.Fatalf("expected ErrTrailingJSONData, got %v", err)
	}
}

func TestAdminDecodeRejectsTrailingDataInEveryMode(t *testing.T) {
	body := `{"killed":false}{"killed":true}`
	for _, mode := range []string{"enforce", "warn", "off"} {
		t.Run(mode, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/admin/v1/test", strings.NewReader(body))
			rec := httptest.NewRecorder()
			var dst decodeFixture
			gwErr := decodeAdminJSONWithMode(rec, req, &dst, mode)
			if gwErr == nil {
				t.Fatalf("mode %q accepted trailing JSON", mode)
			}
			if gwErr.StatusCode != http.StatusBadRequest {
				t.Fatalf("mode %q: expected 400, got %d", mode, gwErr.StatusCode)
			}
			if dst.Killed {
				t.Fatalf("mode %q: destination mutated by trailing value", mode)
			}
		})
	}
}

func TestAdminStrictDecodeRejectsTrailingData(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/v1/test", strings.NewReader(`{"killed":false} trailing`))
	rec := httptest.NewRecorder()
	var dst decodeFixture
	gwErr := decodeAdminJSONStrict(rec, req, &dst)
	if gwErr == nil || gwErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing data, got %+v", gwErr)
	}
}

func TestAdminOptionalDecodeAllowsEmptyBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/v1/test", nil)
	rec := httptest.NewRecorder()
	var dst decodeFixture
	if gwErr := decodeAdminJSONStrictOptional(rec, req, &dst); gwErr != nil {
		t.Fatalf("expected empty body to be allowed, got %+v", gwErr)
	}
}

func TestAdminDecodeOversizedBodyReturns413(t *testing.T) {
	huge := `{"killed":false,"padding":"` + strings.Repeat("x", maxAdminRequestBodyBytes+10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/v1/test", strings.NewReader(huge))
	rec := httptest.NewRecorder()
	var dst decodeFixture
	gwErr := decodeAdminJSONWithMode(rec, req, &dst, "off")
	if gwErr == nil {
		t.Fatal("expected oversized body to be rejected")
	}
	if gwErr.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d (%s)", gwErr.StatusCode, gwErr.Message)
	}
}

func TestDecodeBoundedJSONRejectsTrailingData(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(`{"killed":false}{"killed":true}`))
	rec := httptest.NewRecorder()
	var dst decodeFixture
	gwErr := decodeBoundedJSON(rec, req, 1<<20, &dst, "embedding")
	if gwErr == nil {
		t.Fatal("expected trailing JSON to be rejected")
	}
	if gwErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", gwErr.StatusCode)
	}
}

func TestDecodeBoundedJSONOversizedBodyReturns413(t *testing.T) {
	huge := `{"padding":"` + strings.Repeat("x", 2048) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(huge))
	rec := httptest.NewRecorder()
	var dst decodeFixture
	gwErr := decodeBoundedJSON(rec, req, 128, &dst, "embedding")
	if gwErr == nil || gwErr.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %+v", gwErr)
	}
}
