package main

import (
	"context"
	"errors"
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
	auditpublisher "sprezz-identity/internal/adapters/out/audit"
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
	audit                   port.Event

	// closeDatabase gives the connections back when the server has stopped.
	closeDatabase func()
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
	ctx, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	if err := runServer(ctx, cfg, nil); err != nil {
		log.Printf("Sprezz Identity stopped with an error: %v", err)
		release()
		os.Exit(1)
	}
	log.Println("Server stopped.")
}

// runServer builds the server from the configuration and serves it until ctx is cancelled (a SIGTERM during a deploy, for
// instance), then stops it gracefully: requests being served get time to finish. It returns nil after a clean stop and the
// reason otherwise, which is what lets a test start the whole server, and a refusal to start be a result and not an exit.
//
// listener is where it serves; nil means the port of the configuration. The workers use a context that is cancelled only
// after the server has stopped, so they keep running until then.
func runServer(ctx context.Context, cfg *config.Config, listener net.Listener) error {
	workers, stopWorkers := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWorkers() // also on a failure to start: initDependencies may have started the workers before it failed

	// 1. PURE ENCAPSULATION: Connect DB, run migrations, bootstrap tenants, and spin up workers
	deps, err := initDependencies(workers, cfg)
	if err != nil {
		return err
	}
	// Deferred last, so it runs first: the workers are told to stop before the connections they use are closed.
	defer func() {
		stopWorkers()
		deps.closeDatabase()
	}()

	// 2. DECLARATIVE WIRING: Build central HttpAdapter using fully prepared dependencies
	handler, proxies, err := buildHandler(deps)
	if err != nil {
		return err
	}
	logRateLimitPolicy(handler.policy, deps.cfg.IdentityServer.RateLimit.Nodes)
	logProxyTrust(deps.cfg.AppEnv, proxies)

	settings := serverSettings(deps.cfg.HTTPServer)
	server := httpadapter.NewServer(":"+deps.cfg.Port, handler.adapter.Router(), settings)
	if listener == nil {
		if listener, err = net.Listen("tcp", server.Addr); err != nil {
			return fmt.Errorf("cannot listen on %s: %w", server.Addr, err)
		}
	}

	log.Printf("Sprezz Identity server listening on %s", listener.Addr())
	return httpadapter.Serve(ctx, server, listener, settings.ShutdownTimeout)
}

// builtHandler is the HTTP adapter with the policy it was given, so the startup log can say what is on.
type builtHandler struct {
	adapter *httpadapter.HttpAdapter
	policy  port.RateLimitPolicy
}

// buildHandler wires the HTTP adapter from the use cases and the settings of the configuration. It returns how many reverse
// proxies are trusted, for the startup log.
func buildHandler(deps *dependencies) (builtHandler, int, error) {
	adapter := httpadapter.NewHttpAdapter(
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
		return builtHandler{}, 0, fmt.Errorf("rate limit configuration: %w", err)
	}
	proxies, err := deps.cfg.HTTPServer.ProxyNetworks()
	if err != nil {
		return builtHandler{}, 0, fmt.Errorf("trusted proxy configuration: %w", err)
	}
	adapter.WithRateLimiter(memory.NewRateLimiter(deps.sysClock, 0), ratePolicy)
	adapter.WithAudit(deps.audit)
	adapter.WithBodyLimits(deps.cfg.HTTPServer.BodyLimits())
	adapter.WithTrustedProxies(proxies).WithTransportSecurity(deps.cfg.HTTPServer.HSTSHeader())
	adapter.WithReadiness(deps.readiness)
	return builtHandler{adapter: adapter, policy: ratePolicy}, len(proxies), nil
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

// initDependencies connects to the database, migrates it, bootstraps the administrative tenant, starts the workers and builds
// the use cases. A step that fails is returned, with the connections that were opened closed again.
func initDependencies(ctx context.Context, cfg *config.Config) (*dependencies, error) {
	// 3. Establish connection pool properties for PostgreSQL
	dbConfig, err := pgxpool.ParseConfig(cfg.Database.DSN())
	if err != nil {
		return nil, fmt.Errorf("parse the postgres configuration: %w", err)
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
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	owner, err := openOwnerPool(ctx, cfg)
	if err != nil {
		db.Close()
		return nil, err
	}
	deps, err := wireDependencies(ctx, cfg, db, owner)
	if err != nil {
		closeBoth(db, owner)
		return nil, err
	}
	deps.closeDatabase = func() { closeBoth(db, owner) }
	return deps, nil
}

// closeBoth gives back the connections of the server and, when it has one, those of the owner role.
func closeBoth(db, owner *pgxpool.Pool) {
	db.Close()
	if owner != nil && owner != db {
		owner.Close()
	}
}

// openOwnerPool connects as the database role that owns the tables: it runs the migrations and creates and drops the
// partitions of the audit trail, which the role of the server may not (docs/architecture_blueprint.md section 8.12.4).
// Without an owner connection it is nil, which only the local profile allows: there the one connection does everything.
//
// The pool is small, because it does little, and has no statement timeout, because creating partitions and dropping a month
// can take longer than the one of the server.
func openOwnerPool(ctx context.Context, cfg *config.Config) (*pgxpool.Pool, error) {
	dsn, ok := cfg.Database.OwnerDSN()
	if !ok {
		return nil, errors.New("derive the owner connection: the main connection cannot be read")
	}
	if dsn == "" {
		return nil, nil
	}
	ownerConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// pgx puts the connection string in its errors, and it may hold the password: say what failed, not the string.
		return nil, errors.New("parse the owner connection configuration: the connection string is not valid")
	}
	ownerConfig.MaxConns = 2
	ownerConfig.MinConns = 0
	ownerConfig.MaxConnLifetime = 5 * time.Minute
	delete(ownerConfig.ConnConfig.RuntimeParams, "statement_timeout")
	pool, err := pgxpool.NewWithConfig(ctx, ownerConfig)
	if err != nil {
		return nil, fmt.Errorf("connect to postgres as the owner role: %w", err)
	}
	return pool, nil
}

// wireDependencies is initDependencies on a pool that is open: it migrates, bootstraps and builds what the server runs on.
func wireDependencies(ctx context.Context, cfg *config.Config, db, owner *pgxpool.Pool) (*dependencies, error) {
	sysClock := clock.NewSystemClock()
	if err := db.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	// 4. Run database migrations to ensure table schemas match perfectly
	log.Println("Executing database schema migration hooks...")
	migrator := db
	if owner != nil {
		migrator = owner // the owner of the tables: the role of the server cannot create or alter them
		if err := owner.Ping(ctx); err != nil {
			return nil, fmt.Errorf("ping postgres as the owner role: %w", err)
		}
	}
	if err := postgres.RunDatabaseMigrations(ctx, migrator); err != nil {
		return nil, fmt.Errorf("database schema migration: %w", err)
	}
	log.Println("Database schemas are synchronized and verified.")

	storage := postgres.NewPostgresStorage(db, cfg.AppEnv)

	// Audit events go to the log, for a collector, and to the audit table. The events that an attacker can repeat at will
	// are written to the table in the background and may be dropped under load; the others are written before the
	// caller goes on.
	// The events that an attacker can repeat at will are let through once a minute per kind, address and actor, with the
	// count of the rest on the next one: a flood of refusals is a few events, not a line of the log for each request.
	auditStore := auditpublisher.NewStorePublisher(ctx, storage, sysClock, auditpublisher.DefaultQueueSize)
	auditSinks := auditpublisher.NewCompositePublisher(auditpublisher.NewSlogPublisher(slog.Default(), sysClock), auditStore)
	audit := auditpublisher.NewTally(auditpublisher.NewThrottle(auditSinks, sysClock, auditpublisher.DefaultThrottleWindow, auditpublisher.DefaultThrottleKeys),
		sysClock, auditpublisher.DefaultTallyWindow, auditpublisher.DefaultTallyKeys, nodeName())
	go audit.Run(ctx)
	// What the trail did not get (events dropped under load, refused by the store, or folded by a rollup) is said in the trail of
	// the administrative tenant, and only when there was something to say. It goes straight to the sinks, not through the
	// throttle, and it is not a noisy event, so it is never queued or dropped.
	go auditpublisher.NewStatsReporter(auditSinks, sysClock, auditStore, audit, nodeName(),
		adminTrail(storage, cfg.IdentityServer.AdminTenantDomain)).Run(ctx, auditpublisher.DefaultStatsInterval)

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
		crypto.WithAudit(audit),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize the cryptographic boundaries: %w", err)
	}
	if cfg.MasterKeyPrevious != "" {
		slog.Warn("SPREZZ_MASTER_KEY_PREVIOUS is set: keys wrapped with it are still read. Run the rekey command, then remove it.")
	}

	// Outbound federation traffic (discovery, PAR, token exchange) must go through the SSRF and DNS-rebinding guarded client.
	fedClient := federation.NewFederationHTTPAdapter(httpclient.New(cfg.AppEnv), cfg.AppEnv)

	// Needed for resolution and cross-layered bootstrapping references
	identityProviderUseCase := service.NewIdentityProviderService(storage, storage, cryptoSigner, sysClock, fedClient).WithEvent(audit)
	tenantUseCase := service.NewTenantService(storage, storage, sysClock, identityProviderUseCase, cfg.AppEnv, cfg.IdentityServer.AdminTenantDomain).WithEvent(audit)

	// 6. Execute system master data bootstrapping scripts
	bootstrap := service.NewTenantBootstrapService(storage, storage, tenantUseCase, sysClock, cfg.AppEnv)
	_, err = bootstrap.BootstrapAdminTenant(ctx, cfg.IdentityServer.AdminTenantDomain)
	if err != nil {
		return nil, fmt.Errorf("admin tenant bootstrap: %w", err)
	}

	// 7. Start the continuous asynchronous background loop worker instances
	startTokenPruningWorker(ctx, storage, cfg.IdentityServer.TokenPruningInterval, service.NewSessionJanitor(storage, sysClock).WithEvent(audit))
	startAuditRetention(ctx, cfg, storage, owner, db, audit, sysClock)
	startKeyMaintenanceWorker(ctx, cryptoSigner, port.KeyPolicy{
		RotationInterval: cfg.IdentityServer.KeyRotationInterval,
		LeadTime:         cfg.IdentityServer.KeyLeadTime,
		Retention:        cfg.IdentityServer.KeyRetention,
	}, cfg.IdentityServer.KeyMaintenanceInterval)

	notifier := logout.NewLogoutHttpClient(cfg.AppEnv)
	validator := service.NewOAuthValidatorService(identityProviderUseCase)

	// 8. Instantiate core domain use cases
	userProfileUseCase := service.NewUserProfileService(storage, storage, cryptoSigner, sysClock)
	userRegistrationUseCase := service.NewUserRegistrationService(storage, storage, userProfileUseCase, sysClock).WithEvent(audit)

	ssoSessionUseCase := service.NewSSOSessionService(storage, cryptoSigner, sysClock, cfg.AppEnv, service.SSOSessionPolicy{
		AbsoluteLifetime:      cfg.IdentityServer.SessionAbsoluteLifetime,
		IdleTimeout:           cfg.IdentityServer.SessionIdleTimeout,
		AdminAbsoluteLifetime: cfg.IdentityServer.AdminSessionAbsoluteLifetime,
		AdminIdleTimeout:      cfg.IdentityServer.AdminSessionIdleTimeout,
	}).WithEvent(audit)

	federatedLoginUseCase := service.NewFederationService(
		storage,
		fedClient,
		cryptoSigner,
		sysClock,
		identityProviderUseCase,
		validator,
	).WithEvent(audit)

	authUseCase := service.NewOAuthService(
		storage,
		cryptoSigner,
		audit,
		notifier,
		sysClock,
		ssoSessionUseCase,
		validator,
	)

	localAuthUseCase := service.NewLocalAuthService(storage, cryptoSigner, sysClock).WithEvent(audit)
	adminApplicationUseCase := service.NewApplicationService(storage, storage, sysClock, cryptoSigner).WithEvent(audit)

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
	).WithEvent(audit)

	return &dependencies{
		cfg:                     cfg,
		readiness:               storage,
		storage:                 storage,
		adminStorage:            storage,
		crypto:                  cryptoSigner,
		audit:                   audit,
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
		adminTenantUseCase:      service.NewAdminTenantService(storage, storage, sysClock, tenantUseCase).WithEvent(audit),
		adminUserUseCase:        service.NewAdminUserService(storage, storage, cryptoSigner, sysClock, userProfileUseCase).WithEvent(audit),
		identityProviderUseCase: identityProviderUseCase,
	}, nil
}

// tokenPruner is the one thing the pruning worker asks of the storage.
type tokenPruner interface {
	PruneExpiredTokens(ctx context.Context) error
}

// sessionSweeper ends the browser sessions that are past their deadline and publishes how many ended (service.SessionJanitor).
type sessionSweeper interface {
	Sweep(ctx context.Context) error
}

// startTokenPruningWorker prunes on every tick. The sessions are swept first when there is a sweeper: the links of the sessions
// it removes are pruned by the step after it. A failed sweep is said and does not stop the pruning, and the other way round.
func startTokenPruningWorker(ctx context.Context, storage tokenPruner, interval time.Duration, sweepers ...sessionSweeper) {
	ticker := time.NewTicker(interval)
	go func() {
		log.Printf("Starting background pruning worker for expired tokens and stale sessions (interval: %v)...", interval)
		for {
			select {
			case <-ticker.C:
				for _, sweeper := range sweepers {
					if err := sweeper.Sweep(ctx); err != nil {
						log.Printf("Error during background session sweep: %v", err)
					}
				}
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

// auditMaintenanceRunner is what the worker of the audit trail needs of the service.
type auditMaintenanceRunner interface {
	Maintain(ctx context.Context) (port.AuditMaintenanceResult, error)
}

// startAuditRetention warns when the role of the server could change the audit trail, and keeps the partitions of the trail:
// once right away and then on every tick. The pool is the owner role; in the local profile (no owner connection) the main
// pool is used.
func startAuditRetention(ctx context.Context, cfg *config.Config, storage port.Storage, owner, db *pgxpool.Pool, audit port.Event, clk port.Clock) {
	if protection, ok := storage.(port.AuditProtection); ok && cfg.AppEnv != config.LocalProfile {
		service.WarnIfExposed(ctx, protection)
	}
	pool := owner
	if pool == nil {
		pool = db
	}
	retention := service.NewAuditRetentionService(postgres.NewAuditMaintenance(pool), storage, audit, clk, service.AuditRetentionPolicy{
		Standard:    cfg.Audit.RetentionStandard,
		Noisy:       cfg.Audit.RetentionNoisy,
		MonthsAhead: cfg.Audit.PartitionsAhead,
	}, cfg.IdentityServer.AdminTenantDomain)
	runAuditMaintenance(ctx, retention, cfg.Audit.MaintainInterval)
}

// runAuditMaintenance runs the maintenance once at start, so that the partitions exist before the first event, and then on
// every tick until ctx is done. A run that fails is logged and tried again at the next tick.
func runAuditMaintenance(ctx context.Context, runner auditMaintenanceRunner, interval time.Duration) {
	maintain := func() {
		result, err := runner.Maintain(ctx)
		switch {
		case err != nil:
			log.Printf("Error during background audit trail maintenance: %v", err)
		case result.PartitionsDropped > 0:
			log.Printf("Audit trail: dropped %d expired partition(s).", result.PartitionsDropped)
		}
	}
	maintain()

	if interval <= 0 {
		return // the configuration refuses this; a ticker would panic on it
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		log.Printf("Starting background audit trail maintenance worker (every %v)...", interval)
		for {
			select {
			case <-ticker.C:
				maintain()
			case <-ctx.Done():
				log.Println("Audit trail maintenance worker stopped.")
				return
			}
		}
	}()
}
