package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	httpadapter "sprezz-identity/internal/adapters/in/http"
	"sprezz-identity/internal/adapters/out/clock"
	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/adapters/out/federation"
	"sprezz-identity/internal/adapters/out/logout"
	"sprezz-identity/internal/adapters/out/memory"
	"sprezz-identity/internal/adapters/out/postgres"
	"sprezz-identity/internal/config"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/domain/service"
	"sprezz-identity/internal/pkg/httpclient"

	"github.com/jackc/pgx/v5/pgxpool"
)

type dependencies struct {
	cfg                     *config.Config
	readiness               port.ReadinessChecker
	storage                 port.Storage
	adminStorage            port.AdminStorage
	crypto                  port.Crypto
	sysClock                port.Clock
	tenantUseCase           port.TenantUseCase
	authUseCase             port.AuthUseCase
	federatedLoginUseCase   port.FederatedLoginUseCase
	adminLogonUseCase       port.AdminLogonUseCase
	ssoSessionUseCase       port.SSOSessionUseCase
	userProfileUseCase      port.UserProfileUseCase
	userRegistrationUseCase port.UserRegistrationUseCase
	localAuthUseCase        port.LocalAuthUseCase
	adminApplicationUseCase port.AdminApplicationUseCase
	adminUserUseCase        port.AdminUserUseCase
	adminTenantUseCase      port.AdminTenantUseCase
	identityProviderUseCase port.IdentityProviderUseCase
}

func main() {
	// The configuration is read first: it also parses the command line, which says whether this is the server or a command.
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("Configuration bootstrap error: %v", err)
	}
	configureLogging(cfg)
	if args := flag.Args(); len(args) > 0 {
		os.Exit(runCommand(args, cfg))
	}

	log.Println("Starting Sprezz Identity server...")

	// Create a cancelable root application context for background workers
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. PURE ENCAPSULATION: Connect DB, run migrations, bootstrap tenants, and spin up workers
	deps := initDependencies(ctx, cfg)

	// 2. DECLARATIVE WIRING: Build central HttpAdapter using fully prepared dependencies
	handler := httpadapter.NewHttpAdapter(
		deps.tenantUseCase,
		deps.authUseCase,
		deps.federatedLoginUseCase,
		deps.adminLogonUseCase,
		deps.ssoSessionUseCase,
		deps.userProfileUseCase,
		deps.userRegistrationUseCase,
		deps.localAuthUseCase,
		deps.adminApplicationUseCase,
		deps.adminStorage,
		deps.identityProviderUseCase,
		deps.storage,
		deps.crypto,
		deps.cfg.AppEnv,
		deps.cfg.IdentityServer.AdminTenantDomain,
	).WithAdminUserUseCase(deps.adminUserUseCase).WithAdminTenantUseCase(deps.adminTenantUseCase)

	ratePolicy, err := deps.cfg.IdentityServer.RateLimit.Policy(deps.cfg.AppEnv)
	if err != nil {
		log.Fatalf("Rate limit configuration error: %v", err)
	}
	handler.WithRateLimiter(memory.NewRateLimiter(deps.sysClock, 0), ratePolicy)
	handler.WithBodyLimits(deps.cfg.HTTPServer.BodyLimits())
	proxies, err := deps.cfg.HTTPServer.ProxyNetworks()
	if err != nil {
		log.Fatalf("Trusted proxy configuration error: %v", err)
	}
	handler.WithTrustedProxies(proxies).WithTransportSecurity(deps.cfg.HTTPServer.HSTSHeader())
	handler.WithReadiness(deps.readiness)
	logRateLimitPolicy(ratePolicy, deps.cfg.IdentityServer.RateLimit.Nodes)
	logProxyTrust(deps.cfg.AppEnv, len(proxies))

	settings := serverSettings(deps.cfg.HTTPServer)
	server := httpadapter.NewServer(":"+deps.cfg.Port, handler.Router(), settings)
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("Cannot listen on %s: %v", server.Addr, err)
	}

	// SIGTERM (a deploy, a container stop) and SIGINT stop the server gracefully: requests being served get time to
	// finish. The workers keep running until then, because they use ctx, which is cancelled only after the server stops.
	stop, release := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer release()

	log.Printf("Sprezz Identity server listening on :%s", deps.cfg.Port)
	if err := httpadapter.Serve(stop, server, listener, settings.ShutdownTimeout); err != nil {
		log.Printf("Server stopped with an error: %v", err)
		cancel()
		os.Exit(1)
	}
	log.Println("Server stopped.")
}

// serverSettings turns the configuration into what the HTTP adapter takes.
func serverSettings(c config.HTTPServerConfig) httpadapter.ServerSettings {
	return httpadapter.ServerSettings{
		ReadHeaderTimeout: c.ReadHeaderTimeout,
		ReadTimeout:       c.ReadTimeout,
		WriteTimeout:      c.WriteTimeout,
		IdleTimeout:       c.IdleTimeout,
		MaxHeaderBytes:    c.MaxHeaderBytes,
		ShutdownTimeout:   c.ShutdownTimeout,
	}
}

// configureLogging sets the structured logger of the process from the configuration.
func configureLogging(cfg *config.Config) {
	logLevel := slog.LevelInfo
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: logLevel,
	})))
}

func initDependencies(ctx context.Context, cfg *config.Config) *dependencies {
	sysClock := clock.NewSystemClock()

	// 3. Establish connection pool properties for PostgreSQL
	dbConfig, err := pgxpool.ParseConfig(cfg.GetDSN())
	if err != nil {
		log.Fatalf("Failed to parse postgres configuration: %v", err)
	}
	dbConfig.MaxConns = 25
	dbConfig.MinConns = 10
	dbConfig.MaxConnLifetime = 5 * time.Minute

	timeoutMs := cfg.Database.StatementTimeout.Milliseconds()
	if timeoutMs > 0 {
		dbConfig.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%d", timeoutMs)
	}

	log.Println("Connecting to database...")
	db, err := pgxpool.NewWithConfig(ctx, dbConfig)
	if err != nil {
		log.Fatalf("Failed to connect to postgres: %v", err)
	}

	if err := db.Ping(ctx); err != nil {
		log.Fatalf("Failed to ping postgres: %v", err)
	}

	// 4. Run database migrations to ensure table schemas match perfectly
	log.Println("Executing database schema migration hooks...")
	if err := postgres.RunDatabaseMigrations(ctx, db); err != nil {
		log.Fatalf("Critical database schema migration failure: %v", err)
	}
	log.Println("Database schemas are synchronized and verified.")

	storage := postgres.NewPostgresStorage(db, cfg.AppEnv)

	httpClient := &http.Client{
		Timeout: 10 * time.Second,
	}

	// 5. Initialize cluster-resilient JWTSigner passing master encryption keys
	cryptoSigner, err := crypto.NewJWTSigner(
		storage,
		sysClock,
		httpClient,
		cfg.MasterKey,
		cfg.IdentityServer.AdminTenantDomain,
		cfg.AppEnv,
		crypto.WithPreviousMasterKey(cfg.MasterKeyPrevious),
	)
	if err != nil {
		log.Fatalf("Failed to initialize cryptographic boundaries: %v", err)
	}
	if cfg.MasterKeyPrevious != "" {
		slog.Warn("SPREZZ_MASTER_KEY_PREVIOUS is set: keys wrapped with it are still read. Run the rekey command, then remove it.")
	}

	// Outbound federation traffic (discovery, PAR, token exchange) must go through the SSRF and DNS-rebinding guarded client.
	fedClient := federation.NewFederationHTTPAdapter(httpclient.New(cfg.AppEnv), cfg.AppEnv)

	// Needed for resolution and cross-layered bootstrapping references
	identityProviderUseCase := service.NewIdentityProviderService(storage, storage, cryptoSigner, sysClock, fedClient)
	tenantUseCase := service.NewTenantService(storage, storage, sysClock, identityProviderUseCase, cfg.AppEnv, cfg.IdentityServer.AdminTenantDomain)

	// 6. Execute system master data bootstrapping scripts
	bootstrap := service.NewTenantBootstrapService(storage, storage, tenantUseCase, sysClock, cfg.AppEnv)
	_, err = bootstrap.BootstrapAdminTenant(ctx, cfg.IdentityServer.AdminTenantDomain)
	if err != nil {
		log.Fatalf("Admin tenant bootstrap failed: %v", err)
	}

	// 7. Start the continuous asynchronous background loop worker instances
	startTokenPruningWorker(ctx, storage, cfg.IdentityServer.TokenPruningInterval)
	startKeyMaintenanceWorker(ctx, cryptoSigner, port.KeyPolicy{
		RotationInterval: cfg.IdentityServer.KeyRotationInterval,
		LeadTime:         cfg.IdentityServer.KeyLeadTime,
		Retention:        cfg.IdentityServer.KeyRetention,
	}, cfg.IdentityServer.KeyMaintenanceInterval)

	notifier := logout.NewLogoutHttpClient(cfg.AppEnv)
	validator := service.NewOAuthValidatorService(identityProviderUseCase)

	// 8. Instantiate core domain use cases
	userProfileUseCase := service.NewUserProfileService(storage, storage, cryptoSigner, sysClock)
	userRegistrationUseCase := service.NewUserRegistrationService(storage, storage, userProfileUseCase, sysClock)

	ssoSessionUseCase := service.NewSSOSessionService(storage, cryptoSigner, sysClock, cfg.AppEnv, service.SSOSessionPolicy{
		AbsoluteLifetime:      cfg.IdentityServer.SessionAbsoluteLifetime,
		IdleTimeout:           cfg.IdentityServer.SessionIdleTimeout,
		AdminAbsoluteLifetime: cfg.IdentityServer.AdminSessionAbsoluteLifetime,
		AdminIdleTimeout:      cfg.IdentityServer.AdminSessionIdleTimeout,
	})

	federatedLoginUseCase := service.NewFederationService(
		storage,
		fedClient,
		cryptoSigner,
		sysClock,
		identityProviderUseCase,
		validator,
	)

	authUseCase := service.NewOAuthService(
		storage,
		cryptoSigner,
		nil,
		notifier,
		sysClock,
		ssoSessionUseCase,
		validator,
	)

	localAuthUseCase := service.NewLocalAuthService(storage, cryptoSigner, sysClock)
	adminApplicationUseCase := service.NewApplicationService(storage, storage, sysClock, cryptoSigner)

	adminLogonUseCase := service.NewAdminLogonService(
		storage,
		storage,
		authUseCase,
		cryptoSigner,
		fedClient,
		federatedLoginUseCase,
		sysClock,
		cfg.AppEnv,
		cfg.IdentityServer.AdminTenantDomain,
	)

	return &dependencies{
		cfg:                     cfg,
		readiness:               storage,
		storage:                 storage,
		adminStorage:            storage,
		crypto:                  cryptoSigner,
		sysClock:                sysClock,
		tenantUseCase:           tenantUseCase,
		authUseCase:             authUseCase,
		federatedLoginUseCase:   federatedLoginUseCase,
		adminLogonUseCase:       adminLogonUseCase,
		ssoSessionUseCase:       ssoSessionUseCase,
		userProfileUseCase:      userProfileUseCase,
		userRegistrationUseCase: userRegistrationUseCase,
		localAuthUseCase:        localAuthUseCase,
		adminApplicationUseCase: adminApplicationUseCase,
		adminTenantUseCase:      service.NewAdminTenantService(storage, storage, sysClock, tenantUseCase),
		adminUserUseCase:        service.NewAdminUserService(storage, storage, cryptoSigner, sysClock, userProfileUseCase),
		identityProviderUseCase: identityProviderUseCase,
	}
}

func startTokenPruningWorker(ctx context.Context, storage *postgres.PostgresStorage, interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		log.Printf("Starting background pruning worker for expired tokens and stale sessions (interval: %v)...", interval)
		for {
			select {
			case <-ticker.C:
				if err := storage.PruneExpiredTokens(ctx); err != nil {
					log.Printf("Error during background token/session pruning: %v", err)
				} else {
					log.Println("Successfully pruned expired revoked tokens and stale sessions from database.")
				}
			case <-ctx.Done():
				ticker.Stop()
				log.Println("Pruning worker stopped.")
				return
			}
		}
	}()
}

// startKeyMaintenanceWorker keeps the signing keys of every tenant moving, once right away and then on every tick: it
// stages the next keys of the tenants whose keys are old enough, starts signing with the staged keys whose lead time
// has passed, and retires the keys that were demoted long enough ago. Every node runs it, because each one keeps its own
// keyrings in memory and has to follow what storage says; nodes that run it at the same time are safe.
func startKeyMaintenanceWorker(ctx context.Context, signer port.Crypto, policy port.KeyPolicy, interval time.Duration) {
	maintain := func() {
		done, err := signer.MaintainKeys(ctx, policy)
		if err != nil {
			log.Printf("Error during background signing key maintenance: %v", err)
		}
		if done.Staged > 0 || done.Activated > 0 || done.Retired > 0 {
			log.Printf("Signing keys: staged the next keys of %d tenant(s), %d key(s) started signing, %d key(s) retired.", done.Staged, done.Activated, done.Retired)
		}
	}
	maintain()

	ticker := time.NewTicker(interval)
	go func() {
		log.Printf("Starting background signing key maintenance worker (rotation: %v, lead time: %v, retention: %v, every %v)...", policy.RotationInterval, policy.LeadTime, policy.Retention, interval)
		for {
			select {
			case <-ticker.C:
				maintain()
			case <-ctx.Done():
				ticker.Stop()
				log.Println("Key maintenance worker stopped.")
				return
			}
		}
	}()
}

// logRateLimitPolicy says at startup whether limiting is on and how the client address is determined, since a limiter
// that counts the address of a proxy instead of the client's limits everybody together.
func logRateLimitPolicy(p port.RateLimitPolicy, nodes int) {
	if !p.Enabled {
		log.Println("Rate limiting is off.")
		return
	}
	log.Printf("Rate limiting is on: %d node(s).", nodes)
}

// logProxyTrust says at startup whether any reverse proxy is trusted. Without one the server cannot tell the address of a
// client behind a proxy from the address of the proxy, and cannot tell that a request came in over plain http, so the
// limits count everybody together and the https backstop does nothing.
func logProxyTrust(appEnv string, proxies int) {
	log.Printf("%d trusted prox(ies).", proxies)
	if proxies == 0 && appEnv != "local" {
		log.Println("No reverse proxy is trusted: the address of the connection is used for the limits, and X-Forwarded-For and X-Forwarded-Proto are ignored. Behind a reverse proxy that address is the proxy's: set http_server.trusted_proxies.")
	}
}
