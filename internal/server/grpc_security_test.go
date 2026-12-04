package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a/pb"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func writeTempGRPCTLSPair(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certObj, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(certObj)
	return certPath, keyPath, pool
}

func TestConfigValidate_GRPCEnablementAndTLSPolicy(t *testing.T) {
	t.Run("rejects grpc_port when a2a disabled", func(t *testing.T) {
		cfg := config.Default()
		cfg.Server.Environment = "test"
		cfg.Server.GRPCPort = 9090
		cfg.A2A.Enabled = false
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "a2a.enabled") {
			t.Fatalf("expected error when grpc_port > 0 and a2a.enabled=false, got %v", err)
		}
	})

	t.Run("rejects plaintext grpc in production", func(t *testing.T) {
		cfg := config.Default()
		cfg.Server.Environment = "production"
		cfg.Server.GRPCPort = 9090
		cfg.Auth.MasterAdminKey = "synthetic-prod-admin-key-value-32chars"
		cfg.Auth.MasterEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		cfg.Auth.SessionSecret = "synthetic-prod-session-secret-32chars!!"
		cfg.Storage.Mode = "postgres"
		cfg.Storage.PostgresDSN = "postgres://u:p@localhost:5432/db?sslmode=verify-full"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "grpc_tls_cert_file") {
			t.Fatalf("expected TLS requirement error in production, got %v", err)
		}
		cfg.Server.GRPCAllowInsecureDev = true
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "grpc_allow_insecure_dev") {
			t.Fatalf("expected grpc_allow_insecure_dev rejection in production, got %v", err)
		}
	})

	t.Run("rejects partial TLS cert/key", func(t *testing.T) {
		cfg := config.Default()
		cfg.Server.Environment = "test"
		cfg.Server.GRPCPort = 9090
		cfg.Server.GRPCTLSCertFile = "/tmp/only-cert.pem"
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for partial gRPC TLS cert/key")
		}
	})
}

type denyAllAuthorizer struct {
	deny bool
}

func (d *denyAllAuthorizer) Authorize(_ context.Context, _ *auth.AuthzRequest) (*auth.AuthzDecision, error) {
	if d.deny {
		return &auth.AuthzDecision{Allow: false, Reason: "blocked by external policy"}, nil
	}
	return &auth.AuthzDecision{Allow: true}, nil
}

func TestBuildGRPCServer_EnforcesTLSInboundCIDRAuthorizerAndQuota(t *testing.T) {
	ctx := context.Background()
	certPath, keyPath, pool := writeTempGRPCTLSPair(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"task": map[string]any{
				"id":     "t-grpc-tls",
				"status": map[string]any{"state": "TASK_STATE_COMPLETED"},
			},
		})
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Server.GRPCPort = 9090
	cfg.Server.GRPCTLSCertFile = certPath
	cfg.Server.GRPCTLSKeyFile = keyPath
	cfg.Security.Network.OutboundSSRF.AllowPrivateNetworks = true
	cfg.Security.Network.OutboundSSRF.AllowInsecureHTTP = true
	cfg.Security.Network.InboundCaller.AllowedClientCIDRs = []string{"127.0.0.1/32"}
	cfg.RateLimit.FallbackToLocalOnOutage = true
	cfg.A2A.Enabled = true

	repo := storage.NewMemoryRepository()
	_ = repo.CreateOrganization(ctx, &domain.Organization{ID: "org_g", Name: "Org G", IsActive: true})
	_ = repo.CreateA2AAgent(ctx, &domain.A2AAgent{
		ID:          "ag_g",
		OrgID:       "org_g",
		Name:        "Agent G",
		Slug:        "agent-g",
		EndpointURL: upstream.URL,
		IsActive:    true,
	})
	rawKey := "sk-gw-grpc-full-parity-001"
	_ = repo.CreateVirtualKey(ctx, &domain.VirtualKey{
		ID:               "vk_g",
		OrgID:            "org_g",
		KeyHash:          auth.HashKey(rawKey),
		KeyPrefix:        "sk-gw-gf",
		AllowedEndpoints: []string{"/a2a/*"},
		AllowedA2AAgents: []string{"*"},
		RPMLimit:         1,
		IsActive:         true,
	})

	gw, err := server.New(cfg, repo, nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	authz := &denyAllAuthorizer{deny: true}
	gw.SetCustomAuthorizer(authz)

	grpcSrv, err := gw.BuildGRPCServer()
	if err != nil {
		t.Fatalf("BuildGRPCServer: %v", err)
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	// 1. Plaintext client fails against TLS-enabled gRPC listener.
	plainConn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("plain dial: %v", err)
	}
	defer plainConn.Close()
	plainClient := pb.NewA2AServiceClient(plainConn)
	callCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"authorization", "Bearer "+rawKey,
		"x-a2a-agent-slug", "agent-g",
	))
	if _, err := plainClient.ListTasks(callCtx, &pb.ListTasksRequest{}); err == nil {
		t.Fatal("expected plaintext gRPC call to fail against TLS listener")
	}

	// 2. TLS client reaches customAuthorizer (denied first, then allowed).
	tlsCreds := credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	tlsConn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(tlsCreds))
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer tlsConn.Close()
	client := pb.NewA2AServiceClient(tlsConn)

	if _, err := client.ListTasks(callCtx, &pb.ListTasksRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected customAuthorizer PermissionDenied on gRPC, got %v", err)
	}

	authz.deny = false
	// 3. First SendMessage succeeds; second hits RPM=1 quota (codes.ResourceExhausted).
	req := &pb.SendMessageRequest{
		Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hello"}}}},
	}
	if _, err := client.SendMessage(callCtx, req); err != nil {
		t.Fatalf("expected first SendMessage to succeed over TLS gRPC, got %v", err)
	}
	if _, err := client.SendMessage(callCtx, req); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on second SendMessage exceeding RPM=1, got %v", err)
	}
}

func TestBuildGRPCServer_RejectsDisallowedInboundCIDRAndDisabledA2A(t *testing.T) {
	ctx := context.Background()
	certPath, keyPath, pool := writeTempGRPCTLSPair(t)

	cfg := config.Default()
	cfg.Server.Environment = "test"
	cfg.Server.GRPCPort = 9090
	cfg.Server.GRPCTLSCertFile = certPath
	cfg.Server.GRPCTLSKeyFile = keyPath
	cfg.Security.Network.InboundCaller.AllowedClientCIDRs = []string{"10.99.0.0/16"}
	cfg.A2A.Enabled = true

	gw, err := server.New(cfg, storage.NewMemoryRepository(), nil, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	grpcSrv, err := gw.BuildGRPCServer()
	if err != nil {
		t.Fatalf("BuildGRPCServer: %v", err)
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	tlsCreds := credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(tlsCreds))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	client := pb.NewA2AServiceClient(conn)

	// Unary RPC rejected by inbound CIDR interceptor.
	if _, err := client.ListTasks(ctx, &pb.ListTasksRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied from inbound CIDR unary interceptor, got %v", err)
	}

	// Stream RPC rejected by inbound CIDR interceptor.
	stream, err := client.SendStreamingMessage(ctx, &pb.SendMessageRequest{
		Message: &pb.Message{Role: pb.Role_ROLE_USER, Parts: []*pb.Part{{Content: &pb.Part_Text{Text: "hi"}}}},
	})
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied from inbound CIDR stream interceptor, got %v", err)
	}

	// Disabled A2A refuses to build gRPC server.
	disabledCfg := config.Default()
	disabledCfg.Server.Environment = "test"
	disabledCfg.A2A.Enabled = false
	disabledGW, err := server.New(disabledCfg, storage.NewMemoryRepository(), nil, nil)
	if err != nil {
		t.Fatalf("server.New disabled: %v", err)
	}
	if _, err := disabledGW.BuildGRPCServer(); err == nil {
		t.Fatal("expected BuildGRPCServer to fail when a2a.enabled=false")
	}
}
