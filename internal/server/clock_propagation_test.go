package server

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

func newClockPropagationTestServer(t *testing.T) (*GatewayServer, *storage.MemoryRepository) {
	t.Helper()
	cfg := config.Default()
	cfg.Auth.MasterAdminKey = "test-master-key-clock-propagation"
	cfg.Auth.MasterEncryptionKey = strings.Repeat("ab", 32)
	cfg.Auth.JWTIssuer = "https://issuer.example.com"
	cfg.Auth.OIDCJWKSURL = "https://issuer.example.com/.well-known/jwks.json"
	cfg.Auth.OIDCIssuers = []config.OIDCIssuerConfig{
		{
			Issuer:  "https://issuer-2.example.com",
			JWKSURL: "https://issuer-2.example.com/.well-known/jwks.json",
		},
	}
	cfg.Auth.SSOProviders = []config.SSOProviderConfig{
		{
			ID:           "okta",
			DisplayName:  "Okta",
			Issuer:       "https://okta.example.com",
			ClientID:     "client-1",
			ClientSecret: "secret-1",
		},
	}
	cfg.Auth.SessionTTL = 30 * time.Minute
	cfg.RateLimit.Enabled = true
	cfg.Router.PriorityCapacity.Enabled = true

	repo := storage.NewMemoryRepository()
	gw, err := New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Shutdown(t.Context()) })
	return gw, repo
}

func assertClockComponentsInitialized(t *testing.T, gw *GatewayServer) {
	t.Helper()
	if gw.limiter == nil || gw.authSvc == nil || gw.sessionMgr == nil {
		t.Fatal("expected limiter, authSvc, and sessionMgr to be initialized")
	}
	jv := gw.authSvc.JWTVerifier()
	if jv == nil || jv.VerifierForIssuer("https://issuer.example.com") == nil || jv.VerifierForIssuer("https://issuer-2.example.com") == nil {
		t.Fatal("expected JWTVerifier and OIDCVerifiers to be initialized")
	}
	if gw.authResolver == nil || gw.authResolver.JWTVerifier() != jv {
		t.Fatal("expected authResolver to share jwtVerifier")
	}
	if gw.ssoMgr == nil || gw.ssoStateStore == nil || gw.cliLoginStore == nil {
		t.Fatal("expected ssoMgr, ssoStateStore, and cliLoginStore to be initialized")
	}
	if _, ok := gw.ssoMgr.GetProvider("okta"); !ok {
		t.Fatal("expected okta SSO provider")
	}
	if gw.priorityLimiter == nil || gw.priorityLimiter.Registry() == nil {
		t.Fatal("expected priorityLimiter and ActiveTenantRegistry to be initialized")
	}
}

type clockFixtureTokens struct {
	rawKey     string
	sessToken  string
	cliLoginID string
}

func seedClockFixtures(t *testing.T, ctx context.Context, gw *GatewayServer, repo *storage.MemoryRepository, baseTime time.Time) clockFixtureTokens {
	t.Helper()
	if err := repo.CreateOrganization(ctx, &domain.Organization{ID: "org-clock", Name: "Clock Org", Slug: "clock", IsActive: true}); err != nil {
		t.Fatalf("CreateOrganization: %v", err)
	}
	exp := baseTime.Add(time.Minute)
	issued, err := gw.authSvc.IssueVirtualKey(ctx, &domain.VirtualKey{
		OrgID:     "org-clock",
		Name:      "expiring-key",
		ExpiresAt: &exp,
	})
	if err != nil {
		t.Fatalf("IssueVirtualKey: %v", err)
	}
	if _, err := gw.authSvc.AuthenticateVirtualKey(ctx, issued.RawKey); err != nil {
		t.Fatalf("expected key valid at baseTime, got %v", err)
	}

	issuedSess, err := gw.sessionMgr.IssueSessionWithProvider(ctx, "usr-clock", "org-clock", "", "okta", domain.OperatorRoleOrgAdmin)
	if err != nil {
		t.Fatalf("IssueSessionWithProvider: %v", err)
	}
	if !issuedSess.Session.CreatedAt.Equal(baseTime) {
		t.Fatalf("sessionMgr.CreatedAt = %v, want %v", issuedSess.Session.CreatedAt, baseTime)
	}

	if err := gw.ssoStateStore.Save(ctx, &auth.SSOAuthState{State: "state-clock-1", Provider: "okta"}); err != nil {
		t.Fatalf("ssoStateStore.Save: %v", err)
	}

	cliSession, err := gw.cliLoginStore.Start(ctx, "okta")
	if err != nil {
		t.Fatalf("cliLoginStore.Start: %v", err)
	}
	if !cliSession.CreatedAt.Equal(baseTime) {
		t.Fatalf("cliLoginStore.CreatedAt = %v, want %v", cliSession.CreatedAt, baseTime)
	}

	total, _, err := gw.priorityLimiter.Registry().Register(ctx, "org-clock", "gpt-4.1", "caller-1", "normal")
	if err != nil || total != 1 {
		t.Fatalf("activeTenantRegistry.Register: total=%d err=%v", total, err)
	}

	return clockFixtureTokens{
		rawKey:     issued.RawKey,
		sessToken:  issuedSess.Token,
		cliLoginID: cliSession.LoginID,
	}
}

func assertClockFixturesExpired(t *testing.T, ctx context.Context, gw *GatewayServer, tok clockFixtureTokens) {
	t.Helper()
	if _, err := gw.authSvc.AuthenticateVirtualKey(ctx, tok.rawKey); err == nil {
		t.Fatal("expected virtual key to expire after clock advance")
	}
	if _, _, err := gw.sessionMgr.VerifySession(ctx, tok.sessToken); err == nil {
		t.Fatal("expected operator session to expire after clock advance")
	}
	if _, err := gw.ssoStateStore.Consume(ctx, "state-clock-1"); err == nil {
		t.Fatal("expected SSO state to expire after clock advance")
	}
	if _, err := gw.cliLoginStore.Poll(ctx, tok.cliLoginID); err == nil {
		t.Fatal("expected CLI login session to expire after clock advance")
	}
	totalAfter, _, err := gw.priorityLimiter.Registry().Register(ctx, "org-clock", "gpt-4.1", "caller-2", "normal")
	if err != nil || totalAfter != 1 {
		t.Fatalf("expected caller-1 pruned leaving only caller-2 (total=1), got total=%d err=%v", totalAfter, err)
	}
}

func TestGatewayServer_SetNowFunc_PropagatesAllClockAwareComponents(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	gw, repo := newClockPropagationTestServer(t)
	assertClockComponentsInitialized(t, gw)

	baseTime := time.Date(2030, 5, 1, 12, 0, 0, 0, time.UTC)
	var currentUnixNano atomic.Int64
	currentUnixNano.Store(baseTime.UnixNano())
	clock := domain.Clock(func() time.Time {
		return time.Unix(0, currentUnixNano.Load()).UTC()
	})
	gw.SetNowFunc(clock)

	if got := gw.nowUTC(); !got.Equal(baseTime) {
		t.Fatalf("GatewayServer.nowUTC = %v, want %v", got, baseTime)
	}

	tok := seedClockFixtures(t, ctx, gw, repo, baseTime)
	currentUnixNano.Store(baseTime.Add(2 * time.Hour).UnixNano())
	assertClockFixturesExpired(t, ctx, gw, tok)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			ts := baseTime.Add(time.Duration(offset) * time.Minute)
			gw.SetNowFunc(func() time.Time { return ts })
			_ = gw.nowUTC()
			_, _ = gw.authSvc.AuthenticateVirtualKey(ctx, tok.rawKey)
			_, _, _ = gw.sessionMgr.VerifySession(ctx, tok.sessToken)
		}(i)
	}
	wg.Wait()

	gw.SetNowFunc(nil)
	if delta := time.Since(gw.nowUTC()); delta > time.Minute || delta < -time.Minute {
		t.Fatalf("expected SetNowFunc(nil) to restore wall clock, got delta=%v", delta)
	}
}
