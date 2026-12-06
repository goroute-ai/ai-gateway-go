package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

func TestEmbeddedPostgresPoolOptions(t *testing.T) {
	t.Run("nil_config", func(t *testing.T) {
		opts, err := embeddedPostgresPoolOptions(nil)
		if err != nil {
			t.Fatalf("embeddedPostgresPoolOptions(nil): %v", err)
		}
		if opts.RDSIAM != nil {
			t.Fatalf("expected nil RDSIAM for nil config, got %+v", opts.RDSIAM)
		}
	})

	t.Run("rds_iam_disabled", func(t *testing.T) {
		cfg := config.Default()
		opts, err := embeddedPostgresPoolOptions(cfg)
		if err != nil {
			t.Fatalf("embeddedPostgresPoolOptions: %v", err)
		}
		if opts.RDSIAM != nil {
			t.Fatalf("expected nil RDSIAM when disabled, got %+v", opts.RDSIAM)
		}
	})

	t.Run("rds_iam_enabled_resolves_env_and_ssrf_policy", func(t *testing.T) {
		t.Setenv("TEST_SDK_RDS_REGION", "us-east-2")
		cfg := config.Default()
		cfg.Auth.AllowAmbientCloudIAM = true
		cfg.Storage.RDSIAM = config.RDSIAMConfig{
			Enabled: true,
			Region:  "os.environ/TEST_SDK_RDS_REGION",
			RoleARN: "arn:aws:iam::123456789012:role/sdk-db",
		}
		opts, err := embeddedPostgresPoolOptions(cfg)
		if err != nil {
			t.Fatalf("embeddedPostgresPoolOptions: %v", err)
		}
		if opts.RDSIAM == nil || !opts.RDSIAM.Enabled || !opts.RDSIAM.AllowAmbientCloudIAM {
			t.Fatalf("unexpected RDSIAM flags: %+v", opts.RDSIAM)
		}
		if opts.RDSIAM.Region != "us-east-2" || opts.RDSIAM.RoleARN != "arn:aws:iam::123456789012:role/sdk-db" {
			t.Fatalf("unexpected RDSIAM config: %+v", opts.RDSIAM)
		}
		if opts.RDSIAM.NetPolicy == nil {
			t.Fatalf("expected non-nil outbound SSRF NetPolicy")
		}
	})

	t.Run("rds_iam_enabled_invalid_ssrf_cidr_fails_closed", func(t *testing.T) {
		cfg := config.Default()
		cfg.Storage.RDSIAM = config.RDSIAMConfig{
			Enabled: true,
			Region:  "us-east-1",
		}
		cfg.Security.Network.OutboundSSRF.AllowedPrivateCIDRs = []string{"not-a-cidr"}
		if _, err := embeddedPostgresPoolOptions(cfg); err == nil {
			t.Fatalf("expected error for invalid outbound SSRF CIDR")
		}
	})
}

func TestSDKWithConfigFile_EnforcesPostgresRDSIAMValidation(t *testing.T) {
	encKey := strings.Repeat("ab", 32)
	sessionSecret := "session-secret-" + strings.Repeat("b", 32)

	t.Run("rejects_unverified_tls_for_rds_iam", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "rds_iam_insecure.yaml")
		raw := strings.Join([]string{
			"server:",
			"  environment: development",
			"auth:",
			"  master_encryption_key: " + encKey,
			"  session_secret: " + sessionSecret,
			"storage:",
			"  mode: postgres",
			"  postgres_dsn: postgres://dbuser@127.0.0.1:5432/gateway?sslmode=disable",
			"  rds_iam:",
			"    enabled: true",
			"    region: us-west-2",
			"",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}

		_, err := New(WithSilentLogs(), WithConfigFile(cfgPath))
		if err == nil || !strings.Contains(err.Error(), "rds_iam: PostgreSQL requires certificate-verified TLS") {
			t.Fatalf("expected RDS IAM verified TLS error from NewPostgresPoolWithOptions, got: %v", err)
		}
	})

	t.Run("rejects_missing_region_for_rds_iam", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "rds_iam_missing_region.yaml")
		raw := strings.Join([]string{
			"server:",
			"  environment: development",
			"auth:",
			"  master_encryption_key: " + encKey,
			"  session_secret: " + sessionSecret,
			"storage:",
			"  mode: postgres",
			"  postgres_dsn: postgres://dbuser@127.0.0.1:5432/gateway?sslmode=verify-full",
			"  rds_iam:",
			"    enabled: true",
			"",
		}, "\n")
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}

		_, err := New(WithSilentLogs(), WithConfigFile(cfgPath))
		if err == nil || !strings.Contains(err.Error(), "configure rds iam token provider") {
			t.Fatalf("expected RDS IAM token provider configuration error, got: %v", err)
		}
	})
}
