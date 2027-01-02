package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/latticeve/latticeve/internal/authn"
	"github.com/latticeve/latticeve/internal/authz"
	"github.com/latticeve/latticeve/internal/autoscale"
	"github.com/latticeve/latticeve/internal/cache"
	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/controller"
	"github.com/latticeve/latticeve/internal/database"
	"github.com/latticeve/latticeve/internal/hostagent"
	"github.com/latticeve/latticeve/internal/k3s"
	"github.com/latticeve/latticeve/internal/mailer"
	"github.com/latticeve/latticeve/internal/observability"
	"github.com/latticeve/latticeve/internal/ovn"
	"github.com/latticeve/latticeve/internal/telemetry"
	"github.com/latticeve/latticeve/internal/templates"
	"github.com/latticeve/latticeve/internal/version"
	"github.com/latticeve/latticeve/internal/worker"
	"github.com/latticeve/latticeve/ui"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func configureDBPool(poolCfg *pgxpool.Config, dsn string, envLookup func(string) string) error {
	if poolCfg == nil {
		return nil
	}
	if envLookup == nil {
		envLookup = os.Getenv
	}
	dsnLower := strings.ToLower(dsn)
	if raw := strings.TrimSpace(envLookup("LATTICEVE_DB_MAX_CONNS")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || v < 4 || v > 500 {
			return errors.New("LATTICEVE_DB_MAX_CONNS must be an integer between 4 and 500")
		}
		poolCfg.MaxConns = int32(v)
	} else if !strings.Contains(dsnLower, "pool_max_conns") {
		defaultMax := int32(runtime.NumCPU() * 4)
		if defaultMax < 32 {
			defaultMax = 32
		}
		if defaultMax > 128 {
			defaultMax = 128
		}
		poolCfg.MaxConns = defaultMax
	}
	if raw := strings.TrimSpace(envLookup("LATTICEVE_DB_MIN_CONNS")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || v < 0 || v > int64(poolCfg.MaxConns) {
			return fmt.Errorf("LATTICEVE_DB_MIN_CONNS must be an integer between 0 and %d", poolCfg.MaxConns)
		}
		poolCfg.MinConns = int32(v)
	} else if !strings.Contains(dsnLower, "pool_min_conns") {
		minConns := int32(4)
		if poolCfg.MaxConns > 0 && minConns > poolCfg.MaxConns {
			minConns = poolCfg.MaxConns
		}
		poolCfg.MinConns = minConns
	}
	return nil
}

func run() error {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println(version.Format("latticeve"))
		return nil
	}
	if len(os.Args) >= 2 && os.Args[1] == "init" {
		return runInit(os.Args[2:])
	}
	if len(os.Args) >= 2 && os.Args[1] == "doctor" {
		return runDoctor(os.Args[2:])
	}
	if len(os.Args) >= 2 && os.Args[1] == "create-admin" {
		return runCreateAdmin(os.Args[2:])
	}
	if len(os.Args) >= 2 && os.Args[1] == "reset-password" {
		return runResetPassword(os.Args[2:])
	}
	if len(os.Args) == 4 && os.Args[1] == "agent-ca" {
		switch os.Args[2] {
		case "init":
			return initializeAgentCA(os.Args[3])
		case "stage", "promote", "retire":
			return runAgentCACommand(os.Args[2], os.Args[3])
		}
	}
	if len(os.Args) != 2 || (os.Args[1] != "serve" && os.Args[1] != "migrate" && os.Args[1] != "setup-token" && os.Args[1] != "login-token") {
		return errors.New("usage: latticeve version | init [flags] | doctor [flags] | create-admin [flags] | reset-password [flags] | serve | migrate | setup-token | login-token | agent-ca init <dir> | stage <cert-file> | promote|retire <fingerprint>")
	}
	dsn := os.Getenv("LATTICEVE_DATABASE_URL")
	if dsn == "" {
		return errors.New("LATTICEVE_DATABASE_URL is required")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	if err := configureDBPool(poolCfg, dsn, os.Getenv); err != nil {
		return err
	}
	if poolCfg.ConnConfig.RuntimeParams == nil {
		poolCfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["statement_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["lock_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["lock_timeout"] = "5000"
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()
	switch os.Args[1] {
	case "migrate":
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return database.Migrate(ctx, pool)
	case "setup-token", "login-token":
		return issueLocalAccessCode(ctx, pool, os.Args[1])
	}
	address, tlsConfig, useTLS, err := httpListenerConfig(os.Getenv("LATTICEVE_LISTEN"), os.Getenv("LATTICEVE_TLS_CERT_FILE"), os.Getenv("LATTICEVE_TLS_KEY_FILE"))
	if err != nil {
		return err
	}
	telemetry.ConfigureLogging(os.Stderr)
	telProvider, err := telemetry.Setup(ctx, telemetry.ConfigFromEnv("latticeve-controller", "controller", version.Version, version.Commit))
	if err != nil {
		return fmt.Errorf("initialize telemetry: %w", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := telProvider.Shutdown(shutdownCtx); err != nil {
			log.Printf("telemetry shutdown error: %v", err)
		}
	}()
	controllerMetrics := telemetry.NewControllerMetrics(telProvider.Meter("latticeve/controller"))
	controllerCAPEM, controllerCASHA256, err := controllerEnrollmentCA(os.Getenv("LATTICEVE_TLS_CERT_FILE"), tlsConfig)
	if err != nil {
		return err
	}
	caCertFile, caKeyFile := os.Getenv("LATTICEVE_AGENT_CA_CERT_FILE"), os.Getenv("LATTICEVE_AGENT_CA_KEY_FILE")
	var enrollment *controller.HostEnrollmentService
	var loadedCA *hostagent.CertificateAuthority
	var agentCAFingerprint []byte
	if caCertFile != "" || caKeyFile != "" {
		if caCertFile == "" || caKeyFile == "" || !useTLS {
			return errors.New("host-agent CA requires both CA files and an HTTPS listener")
		}
		ca, err := hostagent.LoadCertificateAuthority(caCertFile, caKeyFile)
		if err != nil {
			return err
		}
		loadedCA = ca
		fingerprint, err := ca.CertificateFingerprint()
		if err != nil {
			return err
		}
		agentCAFingerprint = append([]byte(nil), fingerprint[:]...)
		tlsConfig.ClientCAs = ca.CertPool()
		tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
		rotationCatalog := database.NewCatalog(pool)
		enrollment, err = controller.NewHostEnrollmentServiceWithCA(rotationCatalog, newDynamicHostAgentCA(caCertFile, caKeyFile, rotationCatalog, ca))
		if err != nil {
			return err
		}
	}
	check := func(ctx context.Context) error { return database.Ready(ctx, pool) }
	startup, stop := context.WithTimeout(ctx, 5*time.Second)
	err = check(startup)
	stop()
	if err != nil {
		return errors.New("LatticeVE database is unavailable or not migrated")
	}
	identityCtx, identityCancel := context.WithTimeout(ctx, 5*time.Second)
	err = database.ValidateHostAgentCA(identityCtx, pool, agentCAFingerprint)
	identityCancel()
	if err != nil {
		return fmt.Errorf("validate installation identity: %w", err)
	}
	catalogStore := database.NewCatalog(pool)
	if err := catalogStore.MigratePlaintextCloudInit(ctx); err != nil {
		if strings.TrimSpace(os.Getenv("LATTICEVE_SECRET_KEY")) != "" {
			return fmt.Errorf("migrate plaintext cloud-init: %w", err)
		}
		log.Printf("warning: migrate plaintext cloud-init: %v", err)
	}
	catalogStore.SetPublicURL(os.Getenv("LATTICEVE_PUBLIC_URL"))
	catalogStore.SetControllerCAPEM(controllerCAPEM)
	if rawVis := strings.TrimSpace(os.Getenv("LATTICEVE_DELETED_VISIBILITY")); rawVis != "" {
		vis, err := time.ParseDuration(rawVis)
		if err != nil || vis < 0 {
			return errors.New("LATTICEVE_DELETED_VISIBILITY must be a non-negative duration")
		}
		catalogStore.SetDeletedVisibility(vis)
	}
	if rawDelay := strings.TrimSpace(os.Getenv("LATTICEVE_HA_FAILOVER_DELAY")); rawDelay != "" {
		delay, err := time.ParseDuration(rawDelay)
		if err != nil || delay < 30*time.Second || delay > time.Hour {
			return errors.New("LATTICEVE_HA_FAILOVER_DELAY must be between 30s and 1h")
		}
		catalogStore.SetFailoverDelay(delay)
	}
	if loadedCA != nil {
		syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
		err = database.SyncActiveHostAgentCA(syncCtx, pool, loadedCA.CertificatePEM(), agentCAFingerprint, loadedCA.NotAfter())
		syncCancel()
		if err != nil {
			return fmt.Errorf("sync active host-agent CA: %w", err)
		}
		tlsConfig.GetConfigForClient = dynamicClientCAConfig(tlsConfig, loadedCA, catalogStore)
	}
	authenticator, oidcManager, err := authFromEnv(catalogStore)
	if err != nil {
		return err
	}
	if oidcManager == nil {
		oidcManager, err = authn.NewDynamicOIDCManager(nil, catalogStore)
		if err != nil {
			return err
		}
	}
	reloadOIDC := func(rctx context.Context) error {
		cfgs, err := catalogStore.LoadEnabledOIDCProviderConfigs(rctx)
		if err != nil {
			return err
		}
		return oidcManager.Reload(cfgs)
	}
	oidcInitCtx, oidcInitCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := reloadOIDC(oidcInitCtx); err != nil {
		oidcInitCancel()
		return fmt.Errorf("load OIDC providers: %w", err)
	}
	oidcInitCancel()
	localAdmin, err := localAdminEnabled(address, os.Getenv("LATTICEVE_LOCAL_ADMIN"))
	if err != nil {
		return err
	}
	localStatusCtx, localStatusCancel := context.WithTimeout(ctx, 5*time.Second)
	localStatus, err := catalogStore.LocalAccessStatus(localStatusCtx)
	localStatusCancel()
	if err != nil {
		return fmt.Errorf("check local access status: %w", err)
	}
	if useTLS && authenticator == nil && len(oidcManager.Providers()) == 0 && !localAdmin && !localStatus.LocalAdminPasswordEnabled {
		return errors.New("configure OAuth2/OIDC, create a local administrator account, or enable local administrator access before enabling a TLS listener")
	}
	unreachableAfter, err := hostUnreachableAfter(os.Getenv("LATTICEVE_HOST_UNREACHABLE_AFTER"))
	if err != nil {
		return err
	}
	catalogStore.SetHostUnreachableAfter(unreachableAfter)
	var ovnReconciler *ovn.Reconciler
	var ovnPing func(context.Context) error
	if ovnDB := os.Getenv("LATTICEVE_OVN_NB_DB"); ovnDB != "" {
		cli, err := ovn.NewCLI(ovnDB)
		if err != nil {
			return err
		}
		ovnPing = func(pingCtx context.Context) error {
			_, err := cli.Run(pingCtx, "show")
			return err
		}
		ovnClient, err := ovn.NewClient(cli)
		if err != nil {
			return err
		}
		ovnReconciler, err = ovn.NewReconciler(catalogStore, ovnClient)
		if err != nil {
			return err
		}
		fullInterval, err := ovn.ParseFullReconcileInterval(os.Getenv("LATTICEVE_OVN_FULL_RECONCILE_INTERVAL"))
		if err != nil {
			return err
		}
		ovnReconciler.SetFullReconcileInterval(fullInterval)
	}
	alertMailer := mailer.New()
	webhookDispatcher := observability.NewWebhookDispatcher(catalogStore)
	alertQueue := make(chan catalog.Alert, 128)
	var alertMu sync.Mutex
	alertClosed := false
	var alertWG sync.WaitGroup
	for range 2 {
		alertWG.Add(1)
		go func() {
			defer alertWG.Done()
			for a := range alertQueue {
				mailCtx, mailCancel := context.WithTimeout(context.Background(), 10*time.Second)
				cfg, cfgErr := catalogStore.LoadSMTPConfig(mailCtx)
				if cfgErr == nil && cfg.Enabled && cfg.NotifyAlerts && len(cfg.AlertRecipients) > 0 && mailer.SeverityMeetsThreshold(a.Severity, cfg.MinAlertSeverity) {
					if sendErr := alertMailer.SendAlert(mailCtx, cfg, a); sendErr != nil {
						log.Printf("alert email delivery failed: %v", sendErr)
					}
				}
				mailCancel()

				whCtx, whCancel := context.WithTimeout(context.Background(), 10*time.Second)
				if whErr := webhookDispatcher.DispatchAlert(whCtx, a); whErr != nil {
					log.Printf("alert webhook delivery failed: %v", whErr)
				}
				whCancel()
			}
		}()
	}
	stopAlertWorkers := func() {
		alertMu.Lock()
		if !alertClosed {
			alertClosed = true
			close(alertQueue)
		}
		alertMu.Unlock()
		doneCh := make(chan struct{})
		go func() {
			alertWG.Wait()
			close(doneCh)
		}()
		select {
		case <-doneCh:
		case <-time.After(10 * time.Second):
			log.Printf("timed out waiting for alert delivery workers to drain")
		}
	}
	catalogStore.SetOnAlert(func(alert catalog.Alert) {
		alertMu.Lock()
		defer alertMu.Unlock()
		if alertClosed {
			return
		}
		select {
		case alertQueue <- alert:
		default:
			log.Printf("alert delivery queue full; dropping notification for alert %s", alert.ID)
		}
	})
	alertEvaluator, err := observability.NewAlertEvaluator(catalogStore)
	if err != nil {
		return err
	}
	k3sReconciler, err := k3s.NewReconciler(catalogStore)
	if err != nil {
		return err
	}
	autoscaleReconciler, err := autoscale.NewReconciler(catalogStore)
	if err != nil {
		return err
	}
	backupScheduler, err := worker.NewBackupScheduler(catalogStore)
	if err != nil {
		return err
	}
	snapshotScheduler, err := worker.NewSnapshotScheduler(snapshotPolicyAdapter{catalog: catalogStore})
	if err != nil {
		return err
	}
	var templateStore controller.TemplateContentStore
	var templateImporter *controller.TemplateImporter
	var k3sImageSyncer *controller.K3sImageSyncer
	if templateDir := os.Getenv("LATTICEVE_TEMPLATE_STORE_DIR"); templateDir != "" {
		opened, err := templates.OpenStore(templateDir)
		if err != nil {
			return err
		}
		defer opened.Close()
		templateStore = opened
		templateImporter = &controller.TemplateImporter{Store: opened, Catalog: catalogStore, Logf: log.Printf}
		manifestURL := strings.TrimSpace(os.Getenv("LATTICEVE_K3S_IMAGE_MANIFEST_URL"))
		if manifestURL == "" {
			manifestURL = k3s.DefaultImageCatalogURL
		}
		switch strings.ToLower(manifestURL) {
		case "off", "disabled":
		default:
			interval := 5 * time.Minute
			if raw := strings.TrimSpace(os.Getenv("LATTICEVE_K3S_IMAGE_SYNC_INTERVAL")); raw != "" {
				parsed, parseErr := time.ParseDuration(raw)
				if parseErr != nil || parsed <= 0 {
					return errors.New("LATTICEVE_K3S_IMAGE_SYNC_INTERVAL must be a positive duration")
				}
				interval = parsed
			}
			autoImport := strings.ToLower(strings.TrimSpace(os.Getenv("LATTICEVE_K3S_IMAGE_AUTO_IMPORT")))
			if autoImport == "" {
				autoImport = "off"
			}
			switch autoImport {
			case "off", "matching-arch", "all":
			default:
				return errors.New("LATTICEVE_K3S_IMAGE_AUTO_IMPORT must be off, matching-arch, or all")
			}
			k3sImageSyncer = &controller.K3sImageSyncer{
				Store:       catalogStore,
				Templates:   catalogStore,
				Hosts:       catalogStore,
				ManifestURL: manifestURL,
				Interval:    interval,
				Timeout:     30 * time.Second,
				AutoImport:  autoImport,
				Logf:        log.Printf,
			}
		}
	}
	controllerID := controllerHolderID()
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		err := controller.RunAsLeader(ctx, catalogStore, "controller-loops", controllerID, 15*time.Second, func(leadCtx context.Context) {
			controllerMetrics.SetLeader(true)
			defer controllerMetrics.SetLeader(false)
			var loops sync.WaitGroup
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := controller.RunHostLiveness(leadCtx, catalogStore, unreachableAfter, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "host_liveness", err)
					if err != nil {
						log.Printf("host liveness sweep failed: %v", err)
					}
				}); err != nil {
					log.Printf("host liveness monitor stopped: %v", err)
				}
			}()
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := k3sReconciler.Run(leadCtx, 10*time.Second, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "k3s_reconciler", err)
					if err != nil {
						log.Printf("k3s reconciliation failed: %v", err)
					}
				}); err != nil {
					log.Printf("k3s reconciler stopped: %v", err)
				}
			}()
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := autoscaleReconciler.Run(leadCtx, 15*time.Second, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "autoscale", err)
					if err != nil {
						log.Printf("autoscale reconciliation failed: %v", err)
					}
				}); err != nil {
					log.Printf("autoscale reconciler stopped: %v", err)
				}
			}()
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := backupScheduler.Run(leadCtx, 30*time.Second, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "backup_scheduler", err)
					if err != nil {
						log.Printf("backup scheduler failed: %v", err)
					}
				}); err != nil {
					log.Printf("backup scheduler stopped: %v", err)
				}
			}()
			if templateImporter != nil {
				loops.Add(1)
				go func() {
					defer loops.Done()
					if err := templateImporter.Run(leadCtx, func(err error) {
						controllerMetrics.RecordLoop(leadCtx, "template_importer", err)
						if err != nil {
							log.Printf("template import loop error: %v", err)
						}
					}); err != nil && leadCtx.Err() == nil {
						log.Printf("template importer stopped: %v", err)
					}
				}()
			}
			if k3sImageSyncer != nil {
				loops.Add(1)
				go func() {
					defer loops.Done()
					if err := k3sImageSyncer.Run(leadCtx, func(err error) {
						controllerMetrics.RecordLoop(leadCtx, "k3s_image_sync", err)
						if err != nil {
							log.Printf("k3s image catalog sync error: %v", err)
						}
					}); err != nil && leadCtx.Err() == nil {
						log.Printf("k3s image catalog syncer stopped: %v", err)
					}
				}()
			}
			if ovnReconciler != nil {
				loops.Add(1)
				go func() {
					defer loops.Done()
					if err := ovnReconciler.Run(leadCtx, 10*time.Second, func(err error) {
						controllerMetrics.RecordLoop(leadCtx, "ovn_reconciler", err)
						if err != nil {
							log.Printf("OVN reconciliation failed: %v", err)
						}
					}); err != nil {
						log.Printf("OVN reconciler stopped: %v", err)
					}
				}()
			}
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := snapshotScheduler.Run(leadCtx, 30*time.Second, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "snapshot_scheduler", err)
					if err != nil {
						log.Printf("snapshot scheduler failed: %v", err)
					}
				}); err != nil {
					log.Printf("snapshot scheduler stopped: %v", err)
				}
			}()
			loops.Add(1)
			go func() {
				defer loops.Done()
				if err := alertEvaluator.Run(leadCtx, time.Minute, func(err error) {
					controllerMetrics.RecordLoop(leadCtx, "alert_evaluator", err)
					if err != nil {
						log.Printf("alert evaluator failed: %v", err)
					}
				}); err != nil {
					log.Printf("alert evaluator stopped: %v", err)
				}
			}()
			loops.Add(1)
			go func() {
				defer loops.Done()
				ticker := time.NewTicker(30 * time.Second)
				defer ticker.Stop()
				for {
					reapCtx, reapCancel := context.WithTimeout(leadCtx, 10*time.Second)
					err := catalogStore.ReapExpiredJobs(reapCtx)
					reapCancel()
					controllerMetrics.RecordLoop(leadCtx, "expired_job_reaper", err)
					if err != nil && leadCtx.Err() == nil {
						log.Printf("expired job reaper failed: %v", err)
					}
					select {
					case <-leadCtx.Done():
						return
					case <-ticker.C:
					}
				}
			}()
			loops.Wait()
		}, func(err error) {
			log.Printf("controller leader election error: %v", err)
		})
		if err != nil {
			log.Printf("controller leader election stopped: %v", err)
		}
	}()
	uiAssets, err := ui.Assets()
	if err != nil {
		return err
	}
	policy := authz.New(pool)
	cacheStore, err := cache.OpenFromEnv(ctx, os.Getenv)
	if err != nil {
		return fmt.Errorf("initialize cache: %w", err)
	}
	defer cacheStore.Close()
	log.Printf("cache backend: %s", cacheStore.Backend())
	catalogStore.SetCache(cacheStore)
	taskNotifier := controller.NewTaskNotifier(ctx, cacheStore)
	defer taskNotifier.Close()
	catalogStore.SetOnTaskQueued(taskNotifier.Notify)
	k3sInspector := k3s.NewInspector(15 * time.Second)
	k3sInspector.SetCache(cacheStore)
	consoleHub := controller.NewConsoleHub()
	defer consoleHub.Close()
	opts := controller.HandlerOptions{
		Ready:             check,
		Zones:             catalogStore,
		Projects:          catalogStore,
		Accounts:          catalogStore,
		Memberships:       catalogStore,
		Authenticator:     authenticator,
		PrincipalStates:   catalogStore,
		Authorizer:        policy,
		AccountAuthorizer: policy,
		HostTasks:         catalogStore,
		TemplateStore:     templateStore,
		TemplateRecorder:  catalogStore,
		TemplateImports:   catalogStore,
		NetworkPorts:      catalogStore,
		AgentCARotation:   catalogStore,
		K3sClusters:       catalogStore,
		K3sInspector:      k3sInspector,
		Cache:             cacheStore,
		TaskNotifier:      taskNotifier,
		SecurityGroups:    catalogStore,
		FloatingIPs:       catalogStore,
		ProjectCatalog:    catalogStore,
		VPCs:              catalogStore,
		Extras:            catalogStore,
		Ops:               catalogStore,
		Storage:           catalogStore,
		BackupTargets:     catalogStore,
		Backups:           catalogStore,
		Idempotency:       catalogStore,
		ComputeGroups:     catalogStore,
		AdvancedNet:       catalogStore,
		Console:           consoleHub,
		UI:                uiAssets,
	}
	if enrollment != nil {
		opts.Enrollment = enrollment
	}
	opts.ControllerCAPEM = controllerCAPEM
	opts.ControllerCASHA256 = controllerCASHA256
	if oidcManager != nil {
		opts.OIDC = oidcManager
	}
	opts.OIDCProviders = catalogStore
	opts.OnOIDCChange = reloadOIDC
	opts.SMTP = catalogStore
	opts.Mailer = mailer.New()
	opts.Observability = catalogStore
	opts.TelemetryMetrics = controllerMetrics
	opts.K3sImageSyncer = k3sImageSyncer
	opts.MetricsToken = strings.TrimSpace(os.Getenv("LATTICEVE_METRICS_TOKEN"))
	opts.PublicURL = os.Getenv("LATTICEVE_PUBLIC_URL")
	opts.SetupReadiness = &controller.SetupReadinessDependencies{
		Database:          check,
		SecretKey:         strings.TrimSpace(os.Getenv("LATTICEVE_SECRET_KEY")) != "",
		TLS:               useTLS,
		OVNConfigured:     strings.TrimSpace(os.Getenv("LATTICEVE_OVN_NB_DB")) != "",
		OVNPing:           ovnPing,
		AgentCAConfigured: enrollment != nil && loadedCA != nil,
		ControllerCA:      controllerCAPEM != "" && controllerCASHA256 != "",
		TemplateStore:     templateStore != nil,
	}
	opts.Sessions = catalogStore
	opts.LocalUsers = catalogStore
	if localAdmin {
		opts.LocalAccess = catalogStore
	}
	apiHandler := controller.HandlerWithOptions(opts)
	srv := &http.Server{
		Addr:              address,
		Handler:           apiHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsConfig,
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		if useTLS {
			done <- srv.ServeTLS(listener, os.Getenv("LATTICEVE_TLS_CERT_FILE"), os.Getenv("LATTICEVE_TLS_KEY_FILE"))
			return
		}
		done <- srv.Serve(listener)
	}()
	waitLeader := func() {
		cancel()
		select {
		case <-leaderDone:
		case <-time.After(10 * time.Second):
			log.Printf("timed out waiting for controller leader loops to stop")
		}
	}
	select {
	case err := <-done:
		consoleHub.Close()
		waitLeader()
		stopAlertWorkers()
		return err
	case <-ctx.Done():
		// Drain long-polling agent claim requests immediately before HTTP shutdown.
		taskNotifier.Close()
		shutdown, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		err := srv.Shutdown(shutdown)
		if err != nil {
			_ = srv.Close()
		}
		serveErr := <-done
		consoleHub.Close()
		waitLeader()
		stopAlertWorkers()
		if err != nil {
			return err
		}
		if !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	}
}

type hostAgentCAStore interface {
	TrustedAgentCABundle(context.Context) (catalog.AgentCABundle, error)
}

// dynamicHostAgentCA keeps the live signing CA aligned with the active CA in
// installation_ca_certificates, reloading certificate/key files after a
// promotion instead of retaining the CA loaded at process startup.
type dynamicHostAgentCA struct {
	certFile string
	keyFile  string
	store    hostAgentCAStore

	mu      sync.Mutex
	current *hostagent.CertificateAuthority
}

func newDynamicHostAgentCA(certFile, keyFile string, store hostAgentCAStore, initial *hostagent.CertificateAuthority) *dynamicHostAgentCA {
	return &dynamicHostAgentCA{certFile: certFile, keyFile: keyFile, store: store, current: initial}
}

func (d *dynamicHostAgentCA) resolve(ctx context.Context) (*hostagent.CertificateAuthority, error) {
	bundle, err := d.store.TrustedAgentCABundle(ctx)
	if err != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.current != nil {
			return d.current, nil
		}
		return nil, err
	}
	active := strings.ToLower(strings.TrimSpace(bundle.ActiveFingerprint))
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.current != nil && active != "" {
		if fingerprint, err := d.current.CertificateFingerprint(); err == nil && hex.EncodeToString(fingerprint[:]) == active {
			return d.current, nil
		}
	}
	reloaded, err := hostagent.LoadCertificateAuthority(d.certFile, d.keyFile)
	if err != nil {
		return nil, err
	}
	if active != "" {
		fingerprint, err := reloaded.CertificateFingerprint()
		if err != nil || hex.EncodeToString(fingerprint[:]) != active {
			return nil, errors.New("host-agent CA files do not match the active installation CA")
		}
	}
	d.current = reloaded
	return reloaded, nil
}

func (d *dynamicHostAgentCA) IssueContext(ctx context.Context, hostID string, csr []byte) (hostagent.IssuedCertificate, error) {
	ca, err := d.resolve(ctx)
	if err != nil {
		return hostagent.IssuedCertificate{}, fmt.Errorf("%w: %w", catalog.ErrInvalidState, err)
	}
	return ca.Issue(hostID, csr)
}

func (d *dynamicHostAgentCA) CertificatePEM(ctx context.Context) []byte {
	ca, err := d.resolve(ctx)
	if err != nil || ca == nil {
		return nil
	}
	return ca.CertificatePEM()
}

func initializeAgentCA(directory string) error {
	if directory == "" {
		return errors.New("agent CA output directory is required")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create agent CA directory: %w", err)
	}
	certificateFile, keyFile, err := hostagent.CreateCertificateAuthorityFiles(directory)
	if err != nil {
		return err
	}
	fmt.Printf("Created host-agent CA certificate: %s\n", certificateFile)
	fmt.Printf("Created host-agent CA private key: %s\n", keyFile)
	return nil
}

func runAgentCACommand(action, arg string) error {
	dsn := os.Getenv("LATTICEVE_DATABASE_URL")
	if dsn == "" {
		return errors.New("LATTICEVE_DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	if poolCfg.ConnConfig.RuntimeParams == nil {
		poolCfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["statement_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["lock_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["lock_timeout"] = "5000"
	}
	if _, ok := poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"]; !ok {
		poolCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return errors.New("invalid PostgreSQL configuration")
	}
	defer pool.Close()
	if err := database.Ready(ctx, pool); err != nil {
		return errors.New("LatticeVE database is unavailable or not migrated")
	}
	store := database.NewCatalog(pool)
	switch action {
	case "stage":
		pemBytes, err := os.ReadFile(arg)
		if err != nil {
			return err
		}
		block, rest := pem.Decode(pemBytes)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return errors.New("CA certificate file must contain one PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return errors.New("certificate must be a CA with certificate-signing usage")
		}
		fp := sha256.Sum256(cert.Raw)
		rec, err := store.StageAgentCA(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), fp[:], cert.NotAfter)
		if err != nil {
			return err
		}
		fmt.Printf("Staged host-agent CA %s (%s)\n", rec.Fingerprint, rec.State)
		return nil
	case "promote", "retire":
		fp, err := hex.DecodeString(strings.TrimSpace(arg))
		if err != nil || len(fp) != sha256.Size {
			return errors.New("fingerprint must be a 64-character SHA-256 hex string")
		}
		if action == "promote" {
			rec, err := store.PromoteAgentCA(ctx, fp)
			if err != nil {
				return err
			}
			fmt.Printf("Promoted host-agent CA %s (%s)\n", rec.Fingerprint, rec.State)
			return nil
		}
		rec, err := store.RetireAgentCA(ctx, fp)
		if err != nil {
			return err
		}
		fmt.Printf("Retired host-agent CA %s (%s)\n", rec.Fingerprint, rec.State)
		return nil
	default:
		return errors.New("unsupported agent-ca action")
	}
}

func dynamicClientCAConfig(base *tls.Config, fallbackCA *hostagent.CertificateAuthority, rotation catalog.AgentCARotation) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	var mu sync.Mutex
	var cachedPool *x509.CertPool
	var cachedAt time.Time
	var retryAfter time.Time
	var refreshing bool
	return func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
		now := time.Now()
		mu.Lock()
		pool := cachedPool
		fresh := pool != nil && now.Sub(cachedAt) < 30*time.Second
		shouldRefresh := !fresh && !refreshing && !now.Before(retryAfter)
		if shouldRefresh {
			refreshing = true
		}
		mu.Unlock()
		if shouldRefresh {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			bundle, err := rotation.TrustedAgentCABundle(ctx)
			cancel()
			var parsed *x509.CertPool
			if err == nil && bundle.BundlePEM != "" {
				parsed, err = hostagent.ParseCABundle([]byte(bundle.BundlePEM))
			}
			mu.Lock()
			refreshing = false
			if err == nil && parsed != nil {
				cachedPool = parsed
				cachedAt = time.Now()
				retryAfter = time.Time{}
				pool = parsed
			} else {
				retryAfter = time.Now().Add(5 * time.Second)
				if pool == nil {
					pool = cachedPool
				}
			}
			mu.Unlock()
		}
		if pool == nil {
			pool = fallbackCA.CertPool()
		}
		cloned := base.Clone()
		cloned.ClientCAs = pool
		return cloned, nil
	}
}

func controllerHolderID() string {
	if id := strings.TrimSpace(os.Getenv("LATTICEVE_CONTROLLER_ID")); id != "" {
		return id
	}
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "controller"
	}
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	return fmt.Sprintf("%s-%x", host, suffix)
}

func hostUnreachableAfter(raw string) (time.Duration, error) {
	if raw == "" {
		return 3 * time.Minute, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < 30*time.Second || duration > time.Hour {
		return 0, errors.New("LATTICEVE_HOST_UNREACHABLE_AFTER must be between 30s and 1h")
	}
	return duration, nil
}

func controllerEnrollmentCA(certFile string, config *tls.Config) (string, string, error) {
	if config == nil {
		return "", "", nil
	}
	if certFile == "" || len(config.Certificates) == 0 || len(config.Certificates[0].Certificate) == 0 {
		return "", "", errors.New("controller TLS certificate is unavailable for enrollment CA publication")
	}
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return "", "", fmt.Errorf("read controller TLS certificate for enrollment CA: %w", err)
	}
	var bundle strings.Builder
	rest := raw
	certificates := 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", "", errors.New("controller TLS certificate file contains an invalid certificate")
		}
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}); err != nil {
			return "", "", err
		}
		certificates++
	}
	if certificates == 0 {
		return "", "", errors.New("controller TLS certificate file contains no certificates")
	}
	fingerprint := sha256.Sum256(config.Certificates[0].Certificate[0])
	return bundle.String(), hex.EncodeToString(fingerprint[:]), nil
}

func httpListenerConfig(address, certFile, keyFile string) (string, *tls.Config, bool, error) {
	if certFile == "" && keyFile == "" {
		listenAddress, err := loopbackAddress(address)
		return listenAddress, nil, false, err
	}
	if certFile == "" || keyFile == "" {
		return "", nil, false, errors.New("both TLS certificate and key files are required")
	}
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
		return "", nil, false, errors.New("TLS LATTICEVE_LISTEN must be an explicit IP address and nonzero port")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return "", nil, false, errors.New("invalid TLS certificate or key pair")
	}
	return address, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, true, nil
}

type authProviderEntry struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Issuer       string   `json:"issuer"`
	Audience     string   `json:"audience"`
	Endpoint     string   `json:"endpoint"`
	JWKSURL      string   `json:"jwks_url"`
	AuthURL      string   `json:"auth_url"`
	TokenURL     string   `json:"token_url"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURL  string   `json:"redirect_url"`
	Scopes       []string `json:"scopes"`
}

func authFromEnv(stateStore authn.OIDCStateStore) (controller.TokenAuthenticator, *authn.OIDCManager, error) {
	multi := authn.NewMultiAuthenticator()
	configuredAuth := 0

	legacy, err := oauth2IntrospectorFromEnv()
	if err != nil {
		return nil, nil, err
	}
	if legacy != nil {
		if err := multi.Register(os.Getenv("LATTICEVE_OAUTH2_ISSUER"), legacy, true); err != nil {
			return nil, nil, err
		}
		configuredAuth++
	}

	var oidcConfigs []authn.OIDCProviderConfig
	if providersFile := os.Getenv("LATTICEVE_AUTH_PROVIDERS_FILE"); providersFile != "" {
		raw, err := os.ReadFile(providersFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read LATTICEVE_AUTH_PROVIDERS_FILE: %w", err)
		}
		var entries []authProviderEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, nil, fmt.Errorf("parse LATTICEVE_AUTH_PROVIDERS_FILE: %w", err)
		}
		for _, entry := range entries {
			switch entry.Type {
			case "introspection":
				introspector, err := authn.NewIntrospector(authn.IntrospectionConfig{
					Endpoint:     entry.Endpoint,
					ClientID:     entry.ClientID,
					ClientSecret: entry.ClientSecret,
					Issuer:       entry.Issuer,
					Audience:     entry.Audience,
				})
				if err != nil {
					return nil, nil, fmt.Errorf("provider %q: %w", entry.Name, err)
				}
				if err := multi.Register(entry.Issuer, introspector, true); err != nil {
					return nil, nil, fmt.Errorf("provider %q: %w", entry.Name, err)
				}
				configuredAuth++
			case "jwt":
				jwtAuth, err := authn.NewJWTAuthenticator(authn.JWTConfig{
					Issuer:        entry.Issuer,
					Audience:      entry.Audience,
					JWKSURL:       entry.JWKSURL,
					AllowLoopback: true,
				})
				if err != nil {
					return nil, nil, fmt.Errorf("provider %q: %w", entry.Name, err)
				}
				if err := multi.Register(entry.Issuer, jwtAuth, false); err != nil {
					return nil, nil, fmt.Errorf("provider %q: %w", entry.Name, err)
				}
				configuredAuth++
			case "oidc":
				oidcConfigs = append(oidcConfigs, authn.OIDCProviderConfig{
					Name:         entry.Name,
					Issuer:       entry.Issuer,
					ClientID:     entry.ClientID,
					ClientSecret: entry.ClientSecret,
					RedirectURL:  entry.RedirectURL,
					AuthURL:      entry.AuthURL,
					TokenURL:     entry.TokenURL,
					JWKSURL:      entry.JWKSURL,
					Scopes:       entry.Scopes,
				})
			default:
				return nil, nil, fmt.Errorf("provider %q: unsupported type %q", entry.Name, entry.Type)
			}
		}
	}

	var auth controller.TokenAuthenticator
	if configuredAuth > 0 {
		auth = multi
	}
	var oidcMgr *authn.OIDCManager
	if len(oidcConfigs) > 0 {
		oidcMgr, err = authn.NewOIDCManager(oidcConfigs, stateStore)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid OIDC configuration: %w", err)
		}
	}
	return auth, oidcMgr, nil
}

func oauth2IntrospectorFromEnv() (*authn.Introspector, error) {
	config := authn.IntrospectionConfig{
		Endpoint:     os.Getenv("LATTICEVE_OAUTH2_INTROSPECTION_URL"),
		ClientID:     os.Getenv("LATTICEVE_OAUTH2_CLIENT_ID"),
		ClientSecret: os.Getenv("LATTICEVE_OAUTH2_CLIENT_SECRET"),
		Issuer:       os.Getenv("LATTICEVE_OAUTH2_ISSUER"),
		Audience:     os.Getenv("LATTICEVE_OAUTH2_AUDIENCE"),
	}
	values := []string{config.Endpoint, config.ClientID, config.ClientSecret, config.Issuer, config.Audience}
	configured := 0
	for _, value := range values {
		if value != "" {
			configured++
		}
	}
	if configured == 0 {
		return nil, nil
	}
	if configured != len(values) {
		return nil, errors.New("OAuth2 introspection requires URL, client credentials, issuer, and audience")
	}
	introspector, err := authn.NewIntrospector(config)
	if err != nil {
		return nil, fmt.Errorf("invalid OAuth2 introspection configuration: %w", err)
	}
	return introspector, nil
}

func loopbackAddress(address string) (string, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
		return "", errors.New("LATTICEVE_LISTEN must be an explicit loopback IP and nonzero port")
	}
	return address, nil
}

type snapshotPolicyAdapter struct {
	catalog *database.Catalog
}

func (a snapshotPolicyAdapter) ListDueSnapshotPolicies(ctx context.Context) ([]string, error) {
	return a.catalog.ListDueSnapshotPolicies(ctx)
}

func (a snapshotPolicyAdapter) ExecuteSnapshotPolicy(ctx context.Context, policyID string) error {
	_, err := a.catalog.ExecuteSnapshotPolicy(ctx, policyID)
	return err
}
