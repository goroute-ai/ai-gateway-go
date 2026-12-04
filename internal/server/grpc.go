package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/goroute-ai/ai-gateway-go/internal/a2a"
	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// BuildGRPCServer constructs the native A2A gRPC server with TLS credentials (mandatory
// outside development/test), inbound caller CIDR enforcement, panic recovery interceptors,
// and unified HTTP-equivalent ProtocolAdmission.
func (s *GatewayServer) BuildGRPCServer() (*grpc.Server, error) {
	if s == nil || s.cfg == nil {
		return nil, errors.New("grpc: gateway server is not initialized")
	}
	if !s.cfg.A2A.Enabled {
		return nil, errors.New("grpc: cannot start A2A gRPC server when a2a.enabled is false")
	}

	opts, err := buildGRPCServerOptions(s.cfg)
	if err != nil {
		return nil, err
	}

	grpcSrv := grpc.NewServer(opts...)
	s.NewA2AGRPCServer().Register(grpcSrv)
	return grpcSrv, nil
}

// NewA2AGRPCServer creates an A2A gRPC service handler wired to the server's
// transport-neutral ProtocolAdmission pipeline.
func (s *GatewayServer) NewA2AGRPCServer() *a2a.GRPCServer {
	return a2a.NewGRPCServerWithAdmitter(s.a2aRouter, s.authSvc, s.rbac, s.ProtocolAdmission())
}

func buildGRPCServerOptions(cfg *config.Config) ([]grpc.ServerOption, error) {
	inboundCfg := cfg.Security.Network.InboundCaller
	trustedRealIPHeader := strings.TrimSpace(cfg.Server.TrustedRealIPHeader)
	opts := []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(
			grpcPanicRecoveryUnaryInterceptor,
			grpcInboundCallerUnaryInterceptor(inboundCfg, trustedRealIPHeader),
		),
		grpc.ChainStreamInterceptor(
			grpcPanicRecoveryStreamInterceptor,
			grpcInboundCallerStreamInterceptor(inboundCfg, trustedRealIPHeader),
		),
	}

	certFile := strings.TrimSpace(cfg.Server.GRPCTLSCertFile)
	keyFile := strings.TrimSpace(cfg.Server.GRPCTLSKeyFile)
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("grpc: both server.grpc_tls_cert_file and server.grpc_tls_key_file must be set")
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("grpc: load TLS certificate/key pair: %w", err)
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(tlsCfg)))
		return opts, nil
	}

	if cfg.IsNonDevEnvironment() {
		return nil, fmt.Errorf("grpc: TLS credentials are required in %q environment", cfg.EffectiveEnvironment())
	}
	if cfg.EffectiveEnvironment() == "development" && !cfg.Server.GRPCAllowInsecureDev {
		return nil, errors.New("grpc: plaintext gRPC in development requires server.grpc_allow_insecure_dev=true")
	}
	return opts, nil
}

func grpcPanicRecoveryUnaryInterceptor(
	ctx context.Context,
	req any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (resp any, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			logger.Error("Recovered panic in gRPC unary handler",
				slog.String("method", info.FullMethod),
				slog.String("panic", fmt.Sprint(rec)),
			)
			err = status.Error(codes.Internal, "internal server error")
		}
	}()
	return handler(ctx, req)
}

func grpcPanicRecoveryStreamInterceptor(
	srv any,
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			logger.Error("Recovered panic in gRPC stream handler",
				slog.String("method", info.FullMethod),
				slog.String("panic", fmt.Sprint(rec)),
			)
			err = status.Error(codes.Internal, "internal server error")
		}
	}()
	return handler(srv, ss)
}

func grpcInboundCallerUnaryInterceptor(cfg config.InboundCallerConfig, trustedRealIPHeader string) grpc.UnaryServerInterceptor {
	allowedNets := parseCIDRList(cfg.AllowedClientCIDRs)
	trustedProxies := parseCIDRList(cfg.TrustedProxyCIDRs)
	headerKey := strings.ToLower(strings.TrimSpace(trustedRealIPHeader))
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := validateGRPCInboundCaller(ctx, cfg, allowedNets, trustedProxies, headerKey); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

func grpcInboundCallerStreamInterceptor(cfg config.InboundCallerConfig, trustedRealIPHeader string) grpc.StreamServerInterceptor {
	allowedNets := parseCIDRList(cfg.AllowedClientCIDRs)
	trustedProxies := parseCIDRList(cfg.TrustedProxyCIDRs)
	headerKey := strings.ToLower(strings.TrimSpace(trustedRealIPHeader))
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := validateGRPCInboundCaller(ss.Context(), cfg, allowedNets, trustedProxies, headerKey); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

func validateGRPCInboundCaller(
	ctx context.Context,
	cfg config.InboundCallerConfig,
	allowedNets []*net.IPNet,
	trustedProxies []*net.IPNet,
	trustedRealIPHeader string,
) error {
	ip, hasAddr := extractGRPCClientIP(ctx, trustedProxies, trustedRealIPHeader)
	if len(allowedNets) > 0 {
		if !ipInNets(ip, allowedNets) {
			return status.Error(codes.PermissionDenied, "client IP is not in allowed_client_cidrs")
		}
		return nil
	}
	if !cfg.ExposeOnPublicInternet && hasAddr && !isNonPublicIP(ip) {
		return status.Error(codes.PermissionDenied, "public internet access is disabled by inbound caller policy")
	}
	return nil
}

func extractGRPCClientIP(ctx context.Context, trustedProxies []*net.IPNet, trustedRealIPHeader string) (net.IP, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return nil, false
	}
	rawAddr := strings.TrimSpace(p.Addr.String())
	if rawAddr == "" || rawAddr == "bufconn" {
		return nil, false
	}
	peerIP := extractRemoteIP(rawAddr)
	if peerIP == nil {
		return nil, false
	}
	if len(trustedProxies) > 0 && ipInNets(peerIP, trustedProxies) {
		if forwarded := extractGRPCForwardedIP(ctx, trustedProxies, trustedRealIPHeader); forwarded != nil {
			return forwarded, true
		}
	}
	return peerIP, true
}

func extractGRPCForwardedIP(ctx context.Context, trustedProxies []*net.IPNet, trustedRealIPHeader string) net.IP {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil
	}
	var realIPValues []string
	if headerKey := strings.ToLower(strings.TrimSpace(trustedRealIPHeader)); headerKey != "" {
		realIPValues = md.Get(headerKey)
	}
	return resolveTrustedForwardedIP(realIPValues, md.Get("x-forwarded-for"), trustedProxies)
}
