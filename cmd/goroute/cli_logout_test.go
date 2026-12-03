package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogoutRevoke_RetainsCredentialsOnFailureAndSucceedsOn200(t *testing.T) {
	ctx := context.Background()

	t.Run("remote 401 and 500 fail non-zero and retain credentials file", func(t *testing.T) {
		for _, status := range []int{http.StatusUnauthorized, http.StatusInternalServerError} {
			cfgDir := t.TempDir()
			t.Setenv("GOROUTE_CONFIG_DIR", cfgDir)
			t.Setenv("GOROUTE_URL", "")
			t.Setenv("GOROUTE_API_KEY", "")

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/auth/cli/revoke" || r.Method != http.MethodPost {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"message":"revocation rejected"}}`))
			}))
			defer srv.Close()

			path, err := saveCredentials(Credentials{
				GatewayURL: srv.URL,
				APIKey:     "sk-gw-cli-test-key-" + strings.Repeat("a", 16),
				KeyID:      "vk_cli_1",
			})
			if err != nil {
				t.Fatalf("saveCredentials: %v", err)
			}

			var out bytes.Buffer
			err = run(ctx, []string{"logout", "--revoke"}, &out, &out)
			if err == nil {
				t.Fatalf("status=%d: expected error on failed remote revoke, got nil (stdout=%q)", status, out.String())
			}
			if strings.Contains(out.String(), "Cleared stored") {
				t.Fatalf("status=%d: must not print false local success: %q", status, out.String())
			}
			if _, statErr := os.Stat(path); statErr != nil {
				t.Fatalf("status=%d: credentials file must be retained for retry, stat err: %v", status, statErr)
			}
		}
	})

	t.Run("unreachable gateway fails non-zero and retains credentials file", func(t *testing.T) {
		cfgDir := t.TempDir()
		t.Setenv("GOROUTE_CONFIG_DIR", cfgDir)
		t.Setenv("GOROUTE_URL", "")
		t.Setenv("GOROUTE_API_KEY", "")

		path, err := saveCredentials(Credentials{
			GatewayURL: "http://127.0.0.1:1",
			APIKey:     "sk-gw-cli-test-key-" + strings.Repeat("b", 16),
			KeyID:      "vk_cli_2",
		})
		if err != nil {
			t.Fatalf("saveCredentials: %v", err)
		}

		var out bytes.Buffer
		if err := run(ctx, []string{"logout", "--revoke"}, &out, &out); err == nil {
			t.Fatalf("expected error against unreachable gateway, got nil")
		}
		if _, statErr := os.Stat(path); statErr != nil {
			t.Fatalf("credentials file must be retained after network error: %v", statErr)
		}
	})

	t.Run("200 OK revokes remotely and removes local credentials file", func(t *testing.T) {
		cfgDir := t.TempDir()
		t.Setenv("GOROUTE_CONFIG_DIR", cfgDir)
		t.Setenv("GOROUTE_URL", "")
		t.Setenv("GOROUTE_API_KEY", "")

		var gotKeyID string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotKeyID = body["key_id"]
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		}))
		defer srv.Close()

		path, err := saveCredentials(Credentials{
			GatewayURL: srv.URL,
			APIKey:     "sk-gw-cli-test-key-" + strings.Repeat("c", 16),
			KeyID:      "vk_cli_ok",
		})
		if err != nil {
			t.Fatalf("saveCredentials: %v", err)
		}

		var out bytes.Buffer
		if err := run(ctx, []string{"logout", "--revoke"}, &out, &out); err != nil {
			t.Fatalf("expected nil error on 200 OK revoke, got %v", err)
		}
		if gotKeyID != "vk_cli_ok" {
			t.Fatalf("sent key_id = %q, want vk_cli_ok", gotKeyID)
		}
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("expected credentials file removed after 200 OK revoke, stat err = %v", statErr)
		}
	})

	t.Run("malformed credentials json returns safe parse error", func(t *testing.T) {
		cfgDir := t.TempDir()
		t.Setenv("GOROUTE_CONFIG_DIR", cfgDir)
		t.Setenv("GOROUTE_URL", "")
		t.Setenv("GOROUTE_API_KEY", "")

		badPath := filepath.Join(cfgDir, "credentials.json")
		if err := os.WriteFile(badPath, []byte("{bad-json"), 0o600); err != nil {
			t.Fatalf("write malformed credentials: %v", err)
		}
		_, err := loadCredentials()
		if err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Fatalf("expected malformed credentials parse error, got %v", err)
		}
	})
}
