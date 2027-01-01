package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	auditpublisher "sprezz-identity/internal/adapters/out/audit"
	"sprezz-identity/internal/adapters/out/clock"
	"sprezz-identity/internal/adapters/out/crypto"
	"sprezz-identity/internal/adapters/out/postgres"
	"sprezz-identity/internal/config"
	"sprezz-identity/internal/domain/port"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Exit codes of a command: nothing wrong, a tenant that was not done, and a command that could not run at all.
const (
	exitOK       = 0
	exitFailed   = 1
	exitUsageErr = 2
)

const rekeyUsage = `usage: sprezz-identity rekey [flags]

With no flag it wraps the data encryption key of every tenant with SPREZZ_MASTER_KEY where it is wrapped with
SPREZZ_MASTER_KEY_PREVIOUS still. Nothing is written without -apply.

`

// say writes to the terminal of the operator. A write that fails has nowhere to be reported, so it is not checked.
func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// runCommand runs the command named by the first argument and returns the exit code of the process.
func runCommand(args []string, cfg *config.Config) int {
	switch args[0] {
	case "rekey":
		return runRekey(args[1:], cfg, os.Stdout, os.Stderr)
	default:
		say(os.Stderr, "unknown command %q; the commands are: rekey\n", args[0])
		return exitUsageErr
	}
}

// rekeyFlags parses the flags of the rekey command into its options.
func rekeyFlags(args []string, leadTime time.Duration, stderr io.Writer) (port.RekeyOptions, error) {
	opts := port.RekeyOptions{LeadTime: leadTime}
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		say(stderr, "%s", rekeyUsage)
		fs.PrintDefaults()
	}
	fs.BoolVar(&opts.Apply, "apply", false, "write the changes; without it nothing is written and the report says what would change")
	fs.BoolVar(&opts.RotateDEKs, "rotate-deks", false, "give every tenant a new data encryption key and encrypt its signing keys again with it")
	fs.BoolVar(&opts.RotateSigningKeys, "rotate-signing-keys", false, "stage new signing keys for every tenant now; they sign after the key lead time")
	fs.BoolVar(&opts.RetireDemoted, "retire-demoted", false, "stop every demoted signing key from verifying now; tokens it signed are refused from then on")
	fs.StringVar(&opts.Tenant, "tenant", "", "limit the run to the tenant with this domain")
	if err := fs.Parse(args); err != nil {
		return port.RekeyOptions{}, err
	}
	if fs.NArg() > 0 {
		return port.RekeyOptions{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, nil
}

// runRekey connects to the database with the configuration of the server, runs the engine and prints the report. It
// starts neither the server nor the workers, and it does not run migrations: the server does that.
func runRekey(args []string, cfg *config.Config, stdout, stderr io.Writer) int {
	opts, err := rekeyFlags(args, cfg.IdentityServer.KeyLeadTime, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			say(stderr, "rekey: %v\n", err)
		}
		return exitUsageErr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := connectForCommand(ctx, cfg)
	if err != nil {
		say(stderr, "rekey: %v\n", err)
		return exitFailed
	}
	defer pool.Close()

	storage := postgres.NewPostgresStorage(pool, cfg.AppEnv)
	signer, err := crypto.NewJWTSigner(storage, clock.NewSystemClock(), &http.Client{Timeout: 10 * time.Second},
		cfg.MasterKey, cfg.IdentityServer.AdminTenantDomain, cfg.AppEnv, crypto.WithPreviousMasterKey(cfg.MasterKeyPrevious))
	if err != nil {
		say(stderr, "rekey: %v\n", err)
		return exitFailed
	}

	// A run that writes leaves a trail: to the log and to the audit table. The rekey events are written before Rekey goes on
	// (they are not of the kind that is queued), so none is lost when the command exits.
	sysClock := clock.NewSystemClock()
	audit := auditpublisher.NewCompositePublisher(
		auditpublisher.NewSlogPublisher(slog.Default(), sysClock),
		auditpublisher.NewStorePublisher(ctx, storage, sysClock, auditpublisher.DefaultQueueSize),
	)
	report, err := crypto.NewRekeyer(signer, storage).WithAudit(audit).Rekey(ctx, opts)
	printRekeyReport(stdout, opts, report)
	if err != nil {
		say(stderr, "rekey: %v\n", err)
		return exitFailed
	}
	return rekeyExitCode(opts, report, cfg.MasterKeyPrevious != "", stdout, stderr)
}

// connectForCommand opens a small pool to the database of the configuration.
func connectForCommand(ctx context.Context, cfg *config.Config) (*pgxpool.Pool, error) {
	dbConfig, err := pgxpool.ParseConfig(cfg.Database.DSN())
	if err != nil {
		return nil, fmt.Errorf("parse the postgres configuration: %w", err)
	}
	dbConfig.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, dbConfig)
	if err != nil {
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return pool, nil
}

// rekeyExitCode is not zero when a tenant was not done, and says what is left to do after a run that did everything.
func rekeyExitCode(opts port.RekeyOptions, report port.RekeyReport, previousSet bool, stdout, stderr io.Writer) int {
	if failed := report.Failed(); failed > 0 {
		say(stderr, "rekey: %d tenant(s) failed; fix the cause and run the command again\n", failed)
		return exitFailed
	}
	if opts.Apply && previousSet && opts.Tenant == "" {
		say(stdout, "rekey: every data encryption key is wrapped with SPREZZ_MASTER_KEY now; remove SPREZZ_MASTER_KEY_PREVIOUS and deploy again\n")
	}
	return exitOK
}

// printRekeyReport writes what the run did, one line per tenant. It never prints a key.
func printRekeyReport(w io.Writer, opts port.RekeyOptions, report port.RekeyReport) {
	mode := "dry run, nothing was written (add -apply to do it)"
	if opts.Apply {
		mode = "applied"
	}
	say(w, "rekey: %s\n", mode)
	for _, t := range report.Tenants {
		say(w, "  %-40s %s\n", t.Domain, describeTenantRekey(opts, t))
	}
	say(w, "rekey: %d tenant(s), %d changed, %d failed\n", len(report.Tenants), report.Changed(), report.Failed())
}

// describeTenantRekey is the one-line account of what happened to a tenant.
func describeTenantRekey(opts port.RekeyOptions, t port.TenantRekey) string {
	if t.Err != nil {
		return "FAILED: " + t.Err.Error()
	}
	verb := func(done, would string) string {
		if opts.Apply {
			return done
		}
		return would
	}
	var parts []string
	if t.Rewrapped {
		parts = append(parts, verb("wrapped", "would wrap")+" the data encryption key with the master key")
	}
	if t.DEKRotated {
		parts = append(parts, fmt.Sprintf("%s the data encryption key (%d signing key(s) encrypted again)", verb("replaced", "would replace"), t.KeysResealed))
	}
	if t.KeysStaged > 0 {
		parts = append(parts, fmt.Sprintf("%s %d new signing key(s)", verb("staged", "would stage"), t.KeysStaged))
	}
	if opts.RetireDemoted {
		parts = append(parts, fmt.Sprintf("%s %d demoted signing key(s)", verb("retired", "would retire"), t.KeysRetired))
	}
	if len(parts) == 0 {
		return "nothing to do: " + t.Note
	}
	return strings.Join(parts, "; ")
}
