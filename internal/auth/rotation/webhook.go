package rotation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/redaction"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/redis/go-redis/v9"
)

func acquireRedisPodLock(ctx context.Context, redisFabric *storage.RedisFabric, lockKey, podID string, lockTTL, defaultTTL time.Duration) (bool, error) {
	if redisFabric == nil || redisFabric.Client() == nil {
		return true, nil
	}
	lockMillis := lockTTL.Milliseconds()
	if lockMillis <= 0 {
		lockMillis = defaultTTL.Milliseconds()
	}
	res, err := redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
		return rdb.Do(ctx, "SET", lockKey, podID, "NX", "PX", lockMillis).Result()
	})
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return false, nil
		}
		return false, err
	}
	status, ok := res.(string)
	return ok && status == "OK", nil
}

func releaseRedisPodLock(ctx context.Context, redisFabric *storage.RedisFabric, lockKey, podID string) {
	if redisFabric == nil || redisFabric.Client() == nil {
		return
	}
	relCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, _ = redisFabric.Execute(func(rdb redis.UniversalClient) (any, error) {
		return releaseKeyRotationLockScript.Run(relCtx, rdb, []string{lockKey}, podID).Result()
	})
}

// AuditStore is the narrow storage contract for persisting key lifecycle audit logs.
type AuditStore interface {
	RecordAuditLog(ctx context.Context, log *domain.AuditLog) error
}

// KeyExpiryAlertStore is the narrow storage contract required by KeyExpiryAlertManager.
type KeyExpiryAlertStore interface {
	AuditStore
	ListOrganizations(ctx context.Context) ([]*domain.Organization, error)
}

// KeyRotationStore is the narrow storage contract required by KeyRotationManager.
type KeyRotationStore interface {
	AuditStore
	GetOrganization(ctx context.Context, id string) (*domain.Organization, error)
}

func recordRotationAudit(ctx context.Context, repo AuditStore, log *domain.AuditLog) {
	if repo == nil || log == nil {
		return
	}
	if err := repo.RecordAuditLog(ctx, log); err != nil {
		slog.WarnContext(ctx, "Auth audit persistence or SIEM enqueue failed",
			slog.String("component", "auth"),
			slog.String("error", redaction.Error(err)),
		)
	}
}

func dispatchLifecycleWebhook(
	ctx context.Context,
	client *http.Client,
	netPolicy *network.Policy,
	rawURL string,
	payload any,
) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if netPolicy != nil {
		if err := netPolicy.ValidateURL(parsed); err != nil {
			return err
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if client == nil {
		client = network.NewNoRedirectHTTPClient(netPolicy)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return errors.New("lifecycle webhook returned non-2xx status: " + resp.Status)
	}
	return nil
}
