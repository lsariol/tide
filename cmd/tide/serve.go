package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/lsariol/tide/internal/analytics"
	"github.com/lsariol/tide/internal/api"
	"github.com/lsariol/tide/internal/config"
	"github.com/lsariol/tide/internal/domain"
	"github.com/lsariol/tide/internal/health"
	"github.com/lsariol/tide/internal/ingest"
	"github.com/lsariol/tide/internal/maintenance"
	"github.com/lsariol/tide/internal/source/blackbox"
	"github.com/lsariol/tide/internal/source/cloudflare"
	"github.com/lsariol/tide/internal/source/ranges"
	"github.com/lsariol/tide/internal/source/sonar"
	"github.com/lsariol/tide/internal/store"
)

func openStore(ctx context.Context, env config.Env) (*store.Store, error) {
	return store.Open(ctx, env.DatabaseURL, env.ReaderURL)
}

func newProcessor(cfg *config.File, env config.Env) *ingest.Processor {
	return ingest.NewProcessor(cfg, env.VisitorKey)
}

// runServe runs until SIGINT or SIGTERM; it finishes within Docker's 10 seconds.
func runServe(args []string) int {
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "✗ serve takes no arguments.\nUsage: tide serve")
		return 1
	}
	log := logger(os.Stderr)
	stdout := logger(os.Stdout)
	env, err := config.LoadEnv(os.Getenv, true)
	if err != nil {
		log.Error("can't start", "component", "config", "err", err)
		return 1
	}
	cfg, err := config.Load(env.ConfigPath, env.ConfigExplicit)
	if err != nil {
		log.Error("can't start", "component", "config", "err", err)
		return 1
	}
	if _, statErr := os.Stat(env.ConfigPath); statErr != nil {
		log.Warn("no settings file; using the defaults", "component", "config", "path", env.ConfigPath)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := health.New(time.Now())
	sources, infos := chooseSources(env, &cfg, reg, log)
	engine := &analytics.Engine{Now: time.Now, Sources: infos, OwnHosts: zoneHosts(&cfg), Ignored: cfg.IgnoreProjects}
	var ready atomic.Pointer[store.Store]
	srv, err := api.New(api.Options{
		Engine: engine, Health: reg, Storage: cfg.Storage, Version: env.Version, Verify: cfg.Agents.Verify, Getenv: os.Getenv, Log: log,
		Ready: func(ctx context.Context) error {
			st := ready.Load()
			if st == nil {
				return errors.New("starting: migrations haven't finished")
			}
			return st.Ready(ctx)
		},
		Available: func() bool { return ready.Load() != nil },
		Hold:      cfg.Hold,
		Audit: func(ctx context.Context, consumer, action, subject string) error {
			st := ready.Load()
			if st == nil {
				return errors.New("starting")
			}
			_, err := st.Write.Exec(ctx, `INSERT INTO tide.access_audit (consumer, action, subject) VALUES ($1, $2, $3)`, consumer, action, subject)
			if err == nil {
				log.Info("visitor detail read", "component", "api", "consumer", consumer, "visitor", subject)
			}
			return err
		},
	})
	if err != nil {
		log.Error("can't start", "component", "api", "err", err)
		return 1
	}
	if len(srv.Consumers()) == 0 {
		log.Warn("no API consumer has a token; only /healthz and /readyz answer", "component", "api")
	}
	httpSrv := &http.Server{Addr: env.Addr, Handler: srv, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	errc := make(chan error, 1)
	go func() { errc <- httpSrv.ListenAndServe() }()
	log.Info("server started", "component", "http", "addr", env.Addr, "consumers", srv.Consumers())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		st := startStore(ctx, env, log)
		if st == nil {
			return
		}
		engine.DB = st.Read
		ready.Store(st)
		log.Info("ready", "component", "database")
		var inner sync.WaitGroup
		inner.Add(2)
		go func() { defer inner.Done(); storageLoop(ctx, st, cfg.Storage, log, stdout) }()
		go func() {
			defer inner.Done()
			if cfg.Hold {
				log.Warn("on hold: reading no source and serving no data until hold is off in the settings", "component", "ingest")
				return
			}
			leaseLoop(ctx, env, &cfg, st, reg, sources, log)
		}()
		inner.Wait()
		st.Close()
	}()

	code := 0
	select {
	case err := <-errc:
		log.Error("server stopped", "component", "http", "err", fmt.Errorf("http: %w", err))
		code = 1
		stop()
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("shutdown failed", "component", "http", "err", fmt.Errorf("http: %w", err))
		code = 1
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		log.Warn("workers didn't stop in time; their open transactions roll back", "component", "ingest")
	}
	log.Info("server stopped", "component", "http")
	return code
}

// startStore applies migrations as the migrator, retrying while the database is down, then opens the pools.
func startStore(ctx context.Context, env config.Env, log *slog.Logger) *store.Store {
	wait := time.Second
	for {
		err := store.Migrate(ctx, env.MigratorURL, log)
		if err == nil {
			var st *store.Store
			if st, err = openStore(ctx, env); err == nil {
				return st
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		log.Warn("database not ready; retrying", "component", "database", "err", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

// chooseSources turns on each source whose settings and credentials are present, and describes all of them.
func chooseSources(env config.Env, cfg *config.File, reg *health.Registry, log *slog.Logger) (ingest.Sources, []analytics.SourceInfo) {
	var src ingest.Sources
	var infos []analytics.SourceInfo
	off := func(name, source, partition, why string) {
		reg.Update(name, func(s *health.Source) { s.Enabled, s.State, s.DisabledReason = false, "disabled", why })
		infos = append(infos, analytics.SourceInfo{Source: source, Partition: partition, Capability: "disabled", Note: why})
	}
	// An enabled source without its token stays off, but is reported, so it isn't mistaken for one left off.
	noToken := func(name, source, partition, key string) {
		why := "enabled in the settings, but " + key + " isn't set"
		reg.Update(name, func(s *health.Source) { s.Enabled, s.State, s.DisabledReason = false, health.Misconfigured, why })
		infos = append(infos, analytics.SourceInfo{Source: source, Partition: partition, Capability: "disabled", Note: why})
		log.Error("source can't start", "component", "ingest", "source", name, "key", key,
			"err", fmt.Errorf("config: %s is enabled but %s isn't set; add it in the secret store and the compose file, or disable the source", name, key))
	}
	switch {
	case !cfg.Blackbox.Enabled:
		off(domain.SourceBlackbox, domain.SourceBlackbox, "feed", "blackbox.enabled is false")
	case env.BlackboxToken == "":
		noToken(domain.SourceBlackbox, domain.SourceBlackbox, "feed", config.KeyBlackboxToken)
	default:
		src.Blackbox = blackbox.New(env.BlackboxURL, env.BlackboxToken)
		infos = append(infos, analytics.SourceInfo{Source: domain.SourceBlackbox, Partition: "feed", Capability: "full_within_scope",
			PollInterval: cfg.Blackbox.PollInterval, Note: "origin requests and events the services log, within Blackbox's retention"})
		if cfg.Blackbox.History {
			infos = append(infos, analytics.SourceInfo{Source: domain.SourceBlackbox, Partition: "history", Capability: analytics.CapabilityBackfill,
				PollInterval: cfg.Blackbox.PollInterval, Auxiliary: true, Note: "re-reads Blackbox's history once to fill in client details older records lack"})
		}
	}
	metadataNote := "project hostnames and analytics policies, from each service's labels"
	switch {
	case !cfg.Sonar.Enabled:
		off(ingest.MetadataWorker, ingest.SourceSonar, ingest.MetadataPartition, "sonar.enabled is false: hostnames keep the projects last read")
		infos[len(infos)-1].Auxiliary = true
	case env.SonarToken == "":
		noToken(ingest.MetadataWorker, ingest.SourceSonar, ingest.MetadataPartition, config.KeySonarToken)
		infos[len(infos)-1].Auxiliary = true
	default:
		src.Sonar = sonar.New(env.SonarURL, env.SonarToken)
		infos = append(infos, analytics.SourceInfo{Source: ingest.SourceSonar, Partition: ingest.MetadataPartition, Capability: analytics.CapabilityReference,
			PollInterval: cfg.Sonar.PollInterval, Auxiliary: true, Note: metadataNote})
	}
	if cfg.Agents.Verify {
		src.Ranges = ranges.New()
		for _, l := range domain.RangeLists {
			infos = append(infos, analytics.SourceInfo{Source: ingest.SourceVerification, Partition: l.ID, Capability: analytics.CapabilityReference,
				PollInterval: cfg.Agents.RefreshInterval, Auxiliary: true, Note: "published addresses of " + l.Operator})
		}
	} else {
		reg.Update(ingest.VerificationWorker, func(s *health.Source) {
			s.Enabled, s.State, s.DisabledReason = false, "disabled", "agents.verify is false"
		})
		for _, l := range domain.RangeLists {
			infos = append(infos, analytics.SourceInfo{Source: ingest.SourceVerification, Partition: l.ID, Capability: "disabled",
				Auxiliary: true, Note: "agents.verify is false: agents stay unverified"})
		}
	}
	cf := cfg.Cloudflare
	switch {
	case !cf.Access.Enabled:
		off(domain.SourceAccess, domain.SourceAccess, "account", "off until enabled in the settings")
	case env.CloudflareAccessToken == "":
		noToken(domain.SourceAccess, domain.SourceAccess, "account", config.KeyCFAccessToken)
	default:
		src.Access = cloudflare.New(cf.APIBase, env.CloudflareAccessToken)
		infos = append(infos, analytics.SourceInfo{Source: domain.SourceAccess, Partition: "account", Capability: "observed",
			PollInterval: cf.Access.PollInterval, Note: "authentication decisions, not every request"})
	}
	zoned := func(source string, enabled bool, poll time.Duration, capability, note string) *cloudflare.API {
		switch {
		case !enabled:
			off(source, source, "zones", "off until enabled in the settings")
		case env.CloudflareAnalyticsToken == "":
			noToken(source, source, "zones", config.KeyCFAnalyticToken)
		default:
			for _, z := range cf.Zones {
				label := ""
				if len(z.Hosts) > 0 {
					label = z.Hosts[0]
				}
				infos = append(infos, analytics.SourceInfo{Source: source, Partition: z.Tag, Capability: capability, PollInterval: poll, Note: note, Label: label})
			}
			return cloudflare.New(cf.APIBase, env.CloudflareAnalyticsToken)
		}
		return nil
	}
	src.Security = zoned(domain.SourceSecurity, cf.Security.Enabled, cf.Security.PollInterval, "sampled", "adaptive samples: not complete counts")
	src.Edge = zoned(domain.SourceEdge, cf.Edge.Enabled, cf.Edge.PollInterval, "estimated",
		"every request Cloudflare served, estimated from samples; kept apart from origin counts")
	return src, infos
}

// leaseLoop becomes the ingestion instance when it can, and stops ingesting the moment the lease is lost.
func leaseLoop(ctx context.Context, env config.Env, cfg *config.File, st *store.Store, reg *health.Registry, src ingest.Sources, log *slog.Logger) {
	if src.Blackbox == nil && src.Access == nil && src.Security == nil && src.Edge == nil && src.Sonar == nil {
		reg.SetLeader(false, "no source is enabled")
		log.Warn("no source is enabled; serving stored data only", "component", "ingest")
		<-ctx.Done()
		return
	}
	host, _ := os.Hostname()
	for ctx.Err() == nil {
		lease, ok, err := store.AcquireLease(ctx, env.DatabaseURL, host)
		switch {
		case err != nil:
			reg.SetLeader(false, err.Error())
			log.Warn("can't take the ingestion lease; retrying", "component", "ingest", "err", err)
		case !ok:
			reg.SetLeader(false, "another Tide instance is ingesting")
		default:
			reg.SetLeader(true, "")
			log.Info("ingesting", "component", "ingest", "generation", lease.Generation)
			runCtx, cancel := context.WithCancel(ctx)
			go func() {
				t := time.NewTicker(10 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-runCtx.Done():
						return
					case <-t.C:
						if err := lease.Alive(runCtx); err != nil && runCtx.Err() == nil {
							log.Warn("lost the ingestion lease's connection; stopping ingestion", "component", "ingest", "err", err)
							cancel()
							return
						}
					}
				}
			}()
			r := &ingest.Runner{Cfg: cfg, Store: st, Proc: ingest.NewProcessor(cfg, env.VisitorKey), Norm: ingest.NewNormalizer(cfg),
				Health: reg, Log: log, Now: time.Now, Generation: lease.Generation}
			if err := r.Run(runCtx, src); err != nil {
				log.Warn("ingestion stopped", "component", "ingest", "err", err)
			}
			cancel()
			lease.Release()
			reg.SetLeader(false, "lease released")
		}
		select {
		case <-ctx.Done():
		case <-time.After(15 * time.Second):
		}
	}
}

// storageLoop samples the database's size and writes the size warning to stdout when due.
func storageLoop(ctx context.Context, st *store.Store, cfg config.Storage, log, stdout *slog.Logger) {
	for {
		s, err := maintenance.TakeSample(ctx, st, time.Now())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("storage sample failed", "component", "storage", "err", err)
		} else if _, err := maintenance.WarnIfLarge(ctx, st, cfg, stdout, s.DatabaseBytes, time.Now().UTC()); err != nil && ctx.Err() == nil {
			log.Warn("storage warning check failed", "component", "storage", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.Sample):
		}
	}
}

// zoneHosts are the Cloudflare zones' hosts, without "www.". A referrer from one, or from a project's
// hostname, is internal.
func zoneHosts(cfg *config.File) []string {
	seen := map[string]bool{}
	var out []string
	for _, z := range cfg.Cloudflare.Zones {
		for _, h := range z.Hosts {
			h = strings.TrimPrefix(domain.CleanHost(h), "www.")
			if h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	sort.Strings(out)
	return out
}
