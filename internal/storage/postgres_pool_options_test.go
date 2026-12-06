package storage

import (
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
)

func TestBuildPostgresPoolOptions(t *testing.T) {
	t.Run("disabled_rds_iam_preserves_sizing", func(t *testing.T) {
		opts, err := BuildPostgresPoolOptions(PostgresPoolConfigInput{
			MaxConns:        16,
			MinConns:        2,
			MaxConnLifetime: 10 * time.Minute,
			MaxConnIdleTime: 2 * time.Minute,
		})
		if err != nil {
			t.Fatalf("BuildPostgresPoolOptions: %v", err)
		}
		if opts.MaxConns != 16 || opts.MinConns != 2 || opts.MaxConnLifetime != 10*time.Minute || opts.MaxConnIdleTime != 2*time.Minute {
			t.Fatalf("unexpected pool sizing: %+v", opts)
		}
		if opts.RDSIAM != nil {
			t.Fatalf("expected nil RDSIAM when disabled, got %+v", opts.RDSIAM)
		}
	})

	t.Run("enabled_rds_iam_requires_network_policy", func(t *testing.T) {
		_, err := BuildPostgresPoolOptions(PostgresPoolConfigInput{
			RDSIAMEnabled: true,
			RDSIAMRegion:  "us-west-2",
		})
		if err == nil || !strings.Contains(err.Error(), "outbound network policy is required") {
			t.Fatalf("expected outbound network policy error, got %v", err)
		}
	})

	t.Run("enabled_rds_iam_wires_fields", func(t *testing.T) {
		pol, err := network.NewPolicy(config.OutboundSSRFConfig{})
		if err != nil {
			t.Fatalf("network.NewPolicy: %v", err)
		}
		opts, err := BuildPostgresPoolOptions(PostgresPoolConfigInput{
			RDSIAMEnabled:        true,
			AllowAmbientCloudIAM: true,
			RDSIAMRegion:         "eu-central-1",
			RDSIAMRoleARN:        "arn:aws:iam::123456789012:role/test-db",
			NetPolicy:            pol,
		})
		if err != nil {
			t.Fatalf("BuildPostgresPoolOptions: %v", err)
		}
		if opts.RDSIAM == nil || !opts.RDSIAM.Enabled || !opts.RDSIAM.AllowAmbientCloudIAM {
			t.Fatalf("unexpected RDSIAM flags: %+v", opts.RDSIAM)
		}
		if opts.RDSIAM.Region != "eu-central-1" || opts.RDSIAM.RoleARN != "arn:aws:iam::123456789012:role/test-db" || opts.RDSIAM.NetPolicy != pol {
			t.Fatalf("unexpected RDSIAM fields: %+v", opts.RDSIAM)
		}
	})
}
