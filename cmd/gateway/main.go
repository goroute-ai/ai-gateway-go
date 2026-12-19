package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/runtimecfg"
	"github.com/goroute-ai/ai-gateway-go/internal/security/network"
	"github.com/goroute-ai/ai-gateway-go/internal/server"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
	"github.com/goroute-ai/ai-gateway-go/migrations"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
)

var (
	version = "v0.7.1"
	commit  = "dev"
	date    = "2026-12-19T00:00:00Z"
)

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		return runMigrateCommand(os.Args[2:])
	}

	configPath := flag.String("config", "", "Path to YAML configuration file")
	showVersion := flag.Bool("version", false, "Print version information and exit")
	healthcheck := flag.Bool("healthcheck", false, "Probe local /readyz endpoint and exit")
	validateConfig := flag.Bool("validate-config", false, "validate configuration and exit without connecting to backing services")
	migrateOnly := flag.Bool("migrate-only", false, "run database migrations and exit")
	skipMigrations := flag.Bool("skip-migrations", false, "skip startup database migrations even when storage.auto_migrate is enabled")
	flag.Parse()

	if *showVersion {
		fmt.Printf("GoRoute AI Gateway %s (commit: %s, built: %s)\n", version, commit, date)
		return 0
	}

	if *healthcheck {
		return runHealthcheck()
	}

	const storageModePostgres = "postgres"

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ai-gateway] failed to load config: %s\n", logger.SanitizeError(err))
		return 1
	}
	if cfg.Storage.Mode == storageModePostgres {
		requireVerifiedTLS := cfg.IsNonDevEnvironment() && !cfg.Storage.AllowInsecurePostgresTLS
		if err := storage.ValidatePostgresDSN(cfg.Storage.PostgresDSN, requireVerifiedTLS); err != nil {
			fmt.Fprintf(os.Stderr, "[ai-gateway] failed to validate postgres config: %s\n", logger.SanitizeError(err))
			return 1
		}
	}
	if *validateConfig {
		return 0
	}
	if cfg.OTel.ServiceVersion == "" {
		cfg.OTel.ServiceVersion = version
	}

	// Initialize the centralized enterprise structured logger
	l := logger.Init(logger.Config{
		Level:       cfg.Logging.Level,
		Format:      cfg.Logging.Format,
		Environment: cfg.Server.Environment,
		AddSource:   cfg.Logging.AddSource,
	})
	memLimit := runtimecfg.ConfigureMemoryLimit(runtimecfg.DefaultMemLimitRatioPercent)
	l.Info("Configured Go runtime soft memory limit",
		slog.String("source", memLimit.Source),
		slog.Int64("limit_bytes", memLimit.LimitBytes),
		slog.Int64("cgroup_bytes", memLimit.CgroupBytes),
		slog.Int("ratio_percent", memLimit.RatioPercent),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	poolOptions, err := postgresPoolOptions(cfg)
	if err != nil {
		logger.Error("Invalid PostgreSQL configuration", slog.String("error", err.Error()))
		return 1
	}

	if cfg.IsNonDevEnvironment() {
		if cfg.Storage.Mode == "memory" && cfg.Storage.AllowUnsafeMemoryInProduction {
			l.Warn("Non-development gateway is using ephemeral memory storage")
		}
		if cfg.Storage.Mode == storageModePostgres && cfg.Storage.AllowInsecurePostgresTLS {
			l.Warn("Non-development PostgreSQL TLS verification requirement has been disabled")
		}
	}

	if *migrateOnly {
		if cfg.Storage.Mode != storageModePostgres {
			logger.Error("Migration mode requires storage.mode=postgres")
			return 1
		}
		if err := runMigrationsOnly(ctx, cfg.Storage.PostgresDSN, "migrations", poolOptions); err != nil {
			logger.Error("Database migration failed", slog.String("error", err.Error()))
			return 1
		}
		logger.Info("Database migrations completed successfully")
		return 0
	}

	var repo storage.Repository
	switch cfg.Storage.Mode {
	case storageModePostgres:
		pool, err := storage.NewPostgresPoolWithOptions(ctx, cfg.Storage.PostgresDSN, poolOptions)
		if err != nil {
			logger.Error("Failed to connect to PostgreSQL", slog.String("error", err.Error()))
			return 1
		}
		defer pool.Close()
		if *skipMigrations || !cfg.AutoMigrateEnabled() {
			logger.Info("Skipping startup PostgreSQL migrations; run `gateway migrate` before starting this replica",
				slog.Bool("auto_migrate", cfg.AutoMigrateEnabled()),
				slog.Bool("skip_migrations_flag", *skipMigrations),
			)
		} else if err := storage.RunMigrationsDirOrFS(ctx, pool, "migrations", migrations.UpFS); err != nil {
			logger.Error("Failed to run PostgreSQL migrations", slog.String("error", err.Error()))
			return 1
		}
		pgRepo, err := storage.NewPostgresRepository(ctx, pool)
		if err != nil {
			logger.Error("Failed to initialize PostgresRepository", slog.String("error", err.Error()))
			return 1
		}
		repo = pgRepo
	case "memory":
		repo = storage.NewMemoryRepository()
	default:
		logger.Error("Unsupported storage mode", slog.String("storage_mode", cfg.Storage.Mode))
		return 1
	}

	var redisFabric *storage.RedisFabric
	if cfg.RedisConfigured() {
		redisOpts, err := storageRedisOptions(cfg)
		if err != nil {
			logger.Error("Invalid Redis configuration", slog.String("error", err.Error()))
			return 1
		}
		redisFabric = storage.NewRedisFabricWithOptions(redisOpts)
		defer func() { _ = redisFabric.Close() }()
	}

	gw, err := server.New(cfg, repo, redisFabric, nil)
	if err != nil {
		logger.Error("Failed to initialize server", slog.String("error", err.Error()))
		return 1
	}
	if err := gw.Bootstrap(ctx); err != nil {
		logger.Error("Failed to bootstrap server", slog.String("error", err.Error()))
		_ = gw.Shutdown(context.Background())
		return 1
	}
	gw.Warmup(ctx)
	gw.StartWorkers(ctx)

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.Server.ReadTimeout,
		// Per-request write deadlines are managed via http.ResponseController inside
		// GatewayServer so non-streaming routes obey cfg.Server.WriteTimeout while
		// progressing SSE/audio streams refresh deadlines per flushed chunk.
		WriteTimeout:   0,
		IdleTimeout:    cfg.Server.IdleTimeout,
		MaxHeaderBytes: 1 << 20, // 1 MiB
	}

	errCh := make(chan error, 3)
	go func() {
		l.Info("GoRoute AI Gateway listening",
			slog.String("addr", addr),
			slog.String("storage_mode", cfg.Storage.Mode),
			slog.String("log_level", cfg.Logging.Level),
			slog.String("log_format", cfg.Logging.Format),
		)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	grpcSrv, err := startOptionalGRPCServer(l, cfg, gw, errCh)
	if err != nil {
		return 1
	}

	pprofSrv, err := startOptionalPprofServer(ctx, l, errCh)
	if err != nil {
		return 1
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	exitCode := 0
	sig, runtimeErr := waitForGatewayTermination(sigCh, errCh)
	if runtimeErr != nil {
		logger.Error("Gateway server runtime error; entering coordinated shutdown", slog.String("error", runtimeErr.Error()))
		exitCode = 1
	} else {
		logger.Info("Received OS termination signal; marking /readyz unready and gracefully draining connections...",
			slog.String("signal", sig.String()),
			slog.Duration("drain_delay", cfg.Server.DrainDelay),
		)
	}

	gw.SetDraining(true)
	if cfg.Server.DrainDelay > 0 {
		timer := time.NewTimer(cfg.Server.DrainDelay)
		select {
		case <-timer.C:
		case sig2 := <-sigCh:
			timer.Stop()
			logger.Warn("Received second termination signal during drain_delay; proceeding immediately to shutdown",
				slog.String("signal", sig2.String()),
			)
		}
	}

	exitCode = runCoordinatedShutdown(gw, httpSrv, grpcSrv, pprofSrv, cfg.Server.ShutdownTimeout, exitCode)
	return exitCode
}

func startOptionalGRPCServer(l *slog.Logger, cfg *config.Config, gw *server.GatewayServer, errCh chan<- error) (*grpc.Server, error) {
	if !cfg.A2A.Enabled || cfg.Server.GRPCPort <= 0 {
		return nil, nil
	}
	grpcAddr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.GRPCPort)
	builtGRPC, buildErr := gw.BuildGRPCServer()
	if buildErr != nil {
		logger.Error("Failed to configure A2A gRPC server", slog.String("addr", grpcAddr), slog.String("error", buildErr.Error()))
		return nil, buildErr
	}
	lis, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", grpcAddr)
	if err != nil {
		logger.Error("Failed to listen for A2A gRPC server", slog.String("addr", grpcAddr), slog.String("error", err.Error()))
		return nil, err
	}
	go func() {
		l.Info("A2A gRPC server listening",
			slog.String("addr", grpcAddr),
			slog.Bool("tls_enabled", cfg.Server.GRPCTLSCertFile != ""),
		)
		if err := builtGRPC.Serve(lis); err != nil {
			errCh <- err
		}
	}()
	return builtGRPC, nil
}

func startOptionalPprofServer(ctx context.Context, l *slog.Logger, errCh chan<- error) (*http.Server, error) {
	pprofAddr := strings.TrimSpace(os.Getenv("GATEWAY_PPROF_ADDR"))
	if pprofAddr == "" {
		return nil, nil
	}
	srv, pprofErr := newPprofServer(pprofAddr)
	if pprofErr != nil {
		logger.Error("Invalid GATEWAY_PPROF_ADDR configuration",
			slog.String("addr", pprofAddr),
			slog.String("error", pprofErr.Error()),
		)
		return nil, pprofErr
	}
	pprofLis, listenErr := (&net.ListenConfig{}).Listen(ctx, "tcp", srv.Addr)
	if listenErr != nil {
		logger.Error("Failed to listen for loopback pprof server",
			slog.String("addr", srv.Addr),
			slog.String("error", listenErr.Error()),
		)
		return nil, listenErr
	}
	go func() {
		l.Info("Loopback pprof server listening", slog.String("addr", pprofLis.Addr().String()))
		if serveErr := srv.Serve(pprofLis); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("pprof server: %w", serveErr)
		}
	}()
	return srv, nil
}

// newPprofServer constructs a dedicated-mux pprof HTTP server strictly bound to
// a literal loopback IP address without referencing http.DefaultServeMux.
func newPprofServer(addr string) (*http.Server, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("invalid pprof address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("pprof address %q must bind a literal loopback IP (e.g., 127.0.0.1:6060 or [::1]:6060)", addr)
	}
	portNum, portErr := strconv.Atoi(port)
	if portErr != nil || portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid pprof port %q", port)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return &http.Server{
		Addr:              net.JoinHostPort(ip.String(), port),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}, nil
}

func waitForGatewayTermination(sigCh <-chan os.Signal, errCh <-chan error) (os.Signal, error) {
	select {
	case err := <-errCh:
		return nil, err
	case sig := <-sigCh:
		return sig, nil
	}
}

// runCoordinatedShutdown partitions the shutdown budget across listener drain and
// worker/storage drain, aggregates errors, and returns a non-zero exit code when
// any phase fails.
func runCoordinatedShutdown(gw *server.GatewayServer, httpSrv *http.Server, grpcSrv *grpc.Server, pprofSrv *http.Server, total time.Duration, exitCode int) int {
	if total <= 0 {
		total = 30 * time.Second
	}
	listenerBudget := total * 2 / 5
	workerBudget := total * 2 / 5
	if listenerBudget <= 0 {
		listenerBudget = total
	}
	if workerBudget <= 0 {
		workerBudget = total
	}

	var shutdownErrs []error

	listenerCtx, listenerCancel := context.WithTimeout(context.Background(), listenerBudget)
	defer listenerCancel()
	if grpcSrv != nil {
		grpcDone := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop()
			close(grpcDone)
		}()
		select {
		case <-grpcDone:
		case <-listenerCtx.Done():
			grpcSrv.Stop()
			shutdownErrs = append(shutdownErrs, fmt.Errorf("gRPC graceful stop timed out: %w", listenerCtx.Err()))
		}
	}
	if err := httpSrv.Shutdown(listenerCtx); err != nil {
		shutdownErrs = append(shutdownErrs, fmt.Errorf("HTTP shutdown: %w", err))
	}
	if pprofSrv != nil {
		if err := pprofSrv.Shutdown(listenerCtx); err != nil {
			shutdownErrs = append(shutdownErrs, fmt.Errorf("pprof shutdown: %w", err))
		}
	}

	workerCtx, workerCancel := context.WithTimeout(context.Background(), workerBudget)
	defer workerCancel()
	if err := gw.Shutdown(workerCtx); err != nil {
		shutdownErrs = append(shutdownErrs, fmt.Errorf("gateway worker shutdown: %w", err))
	}

	if len(shutdownErrs) > 0 {
		for _, shutdownErr := range shutdownErrs {
			logger.Error("Shutdown phase did not complete cleanly", slog.String("error", shutdownErr.Error()))
		}
		logger.Error("GoRoute AI Gateway shutdown completed with errors")
		return 1
	}
	logger.Info("GoRoute AI Gateway shutdown complete")
	return exitCode
}

func postgresPoolOptions(cfg *config.Config) (storage.PostgresPoolOptions, error) {
	if cfg == nil {
		return storage.PostgresPoolOptions{}, nil
	}
	iam := cfg.Storage.RDSIAM
	var policy *network.Policy
	if iam.Enabled {
		var err error
		policy, err = network.NewPolicy(cfg.Security.Network.OutboundSSRF)
		if err != nil {
			return storage.PostgresPoolOptions{}, err
		}
	}
	return storage.BuildPostgresPoolOptions(storage.PostgresPoolConfigInput{
		RDSIAMEnabled:        iam.Enabled,
		AllowAmbientCloudIAM: cfg.Auth.AllowAmbientCloudIAM,
		RDSIAMRegion:         config.ResolveEnvValue(iam.Region),
		RDSIAMAccessKeyID:    config.ResolveEnvValue(iam.AccessKeyID),
		RDSIAMSecretKey:      config.ResolveEnvValue(iam.SecretAccessKey),
		RDSIAMSessionToken:   config.ResolveEnvValue(iam.SessionToken),
		RDSIAMRoleARN:        config.ResolveEnvValue(iam.RoleARN),
		RDSIAMWebIdentity:    config.ResolveEnvValue(iam.WebIdentityFile),
		NetPolicy:            policy,
	})
}

// storageRedisOptions builds Redis universal options, honoring rediss:// URLs and
// storage.redis_tls (custom CA, client mTLS, and server name).
func storageRedisOptions(cfg *config.Config) (*redis.UniversalOptions, error) {
	addrs := append([]string(nil), cfg.Storage.RedisAddrs...)
	if len(addrs) == 0 {
		if addr := strings.TrimSpace(cfg.Storage.RedisAddr); addr != "" {
			addrs = []string{addr}
		}
	}
	if len(addrs) == 0 {
		return nil, nil
	}

	var tlsConfig *tls.Config
	if cfg.Storage.RedisTLS.Enabled {
		built, err := storage.BuildRedisTLSConfig(
			cfg.Storage.RedisTLS.CAFile,
			cfg.Storage.RedisTLS.CertFile,
			cfg.Storage.RedisTLS.KeyFile,
			cfg.Storage.RedisTLS.ServerName,
		)
		if err != nil {
			return nil, err
		}
		tlsConfig = built
	}

	return storage.BuildRedisUniversalOptions(
		addrs,
		cfg.Storage.RedisMasterName,
		cfg.Storage.RedisPass,
		cfg.Storage.RedisDB,
		cfg.Storage.RedisTLS.Enabled,
		tlsConfig,
	)
}

// validateMigratePostgresConfig enforces PostgreSQL storage mode and TLS DSN
// requirements for the migrate CLI subcommand before opening a connection pool.
func validateMigratePostgresConfig(cfg *config.Config) error {
	if cfg == nil {
		return errors.New("configuration is required")
	}
	if cfg.Storage.Mode != "postgres" {
		return errors.New("migration mode requires storage.mode=postgres")
	}
	requireVerifiedTLS := cfg.IsNonDevEnvironment() && !cfg.Storage.AllowInsecurePostgresTLS
	return storage.ValidatePostgresDSN(cfg.Storage.PostgresDSN, requireVerifiedTLS)
}

// runMigrateCommand implements `gateway migrate [-config path] [-dry-run] [-adopt-baseline]`.
func runMigrateCommand(args []string) int {
	fs := flag.NewFlagSet("gateway migrate", flag.ContinueOnError)
	configPath := fs.String("config", "", "Path to YAML configuration file")
	dryRun := fs.Bool("dry-run", false, "verify migration checksums and report pending migrations without applying them")
	adoptBaseline := fs.Bool("adopt-baseline", false, "verify a legacy pre-consolidation schema and atomically adopt the consolidated 0001_initial_schema baseline")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ai-gateway] failed to load config: %s\n", logger.SanitizeError(err))
		return 1
	}
	l := logger.Init(logger.Config{
		Level:       cfg.Logging.Level,
		Format:      cfg.Logging.Format,
		Environment: cfg.Server.Environment,
		AddSource:   cfg.Logging.AddSource,
	})
	if err := validateMigratePostgresConfig(cfg); err != nil {
		l.Error("Invalid PostgreSQL migration configuration", slog.String("error", logger.SanitizeError(err)))
		return 1
	}
	if cfg.IsNonDevEnvironment() && cfg.Storage.AllowInsecurePostgresTLS {
		l.Warn("Non-development PostgreSQL TLS verification requirement has been disabled")
	}
	poolOptions, err := postgresPoolOptions(cfg)
	if err != nil {
		l.Error("Invalid PostgreSQL configuration", slog.String("error", logger.SanitizeError(err)))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	pool, err := storage.NewPostgresPoolWithOptions(ctx, cfg.Storage.PostgresDSN, poolOptions)
	if err != nil {
		l.Error("Failed to connect to PostgreSQL", slog.String("error", logger.SanitizeError(err)))
		return 1
	}
	defer pool.Close()
	if *adoptBaseline {
		report, adoptErr := storage.AdoptBaselineDirOrFS(ctx, pool, "migrations", migrations.UpFS, storage.AdoptBaselineOptions{DryRun: *dryRun})
		if adoptErr != nil {
			l.Error("Consolidated baseline adoption failed", slog.String("error", logger.SanitizeError(adoptErr)), slog.Bool("dry_run", *dryRun))
			return 1
		}
		l.Info("Consolidated baseline adoption completed successfully",
			slog.Bool("dry_run", *dryRun),
			slog.Bool("already_consolidated", report.AlreadyConsolidated),
			slog.Bool("applied_outbox_shard_delta", report.AppliedOutboxShardDelta),
			slog.Int("replaced_legacy_rows", report.ReplacedLegacyRows),
			slog.String("baseline_checksum", report.BaselineChecksum),
			slog.String("verification_mode", report.VerificationMode),
		)
		return 0
	}
	if err := storage.RunMigrationsDirOrFSWithOptions(ctx, pool, "migrations", migrations.UpFS, storage.MigrationOptions{DryRun: *dryRun}); err != nil {
		l.Error("Database migration failed", slog.String("error", logger.SanitizeError(err)), slog.Bool("dry_run", *dryRun))
		return 1
	}
	l.Info("Database migrations completed successfully", slog.Bool("dry_run", *dryRun))
	return 0
}

// runMigrationsOnly connects to PostgreSQL using dsn, runs all pending migrations in migrationsDir,
// and closes the pool before returning.
func runMigrationsOnly(ctx context.Context, dsn, migrationsDir string, options storage.PostgresPoolOptions) error {
	if dsn == "" {
		return fmt.Errorf("postgres DSN is required for -migrate-only")
	}
	pool, err := storage.NewPostgresPoolWithOptions(ctx, dsn, options)
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	defer pool.Close()
	if err := storage.RunMigrationsDirOrFS(ctx, pool, migrationsDir, migrations.UpFS); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// runHealthcheck probes the local /readyz endpoint for container liveness/readiness checks.
func runHealthcheck() int {
	port := 8080
	if raw := os.Getenv("GATEWAY_PORT"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port))+"/readyz", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ai-gateway] healthcheck failed: %v\n", err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second} // nosemgrep: goroute-ssrf-outbound-http -- loopback 127.0.0.1 /readyz container healthcheck
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ai-gateway] healthcheck failed: %v\n", err)
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "[ai-gateway] healthcheck returned HTTP %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
