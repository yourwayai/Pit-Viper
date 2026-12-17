package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
	"github.com/yourwayai/Pit-Viper/internal/server/alert"
	"github.com/yourwayai/Pit-Viper/internal/server/api"
	"github.com/yourwayai/Pit-Viper/internal/server/config"
	"github.com/yourwayai/Pit-Viper/internal/server/crypto"
	"github.com/yourwayai/Pit-Viper/internal/server/storage"
	"github.com/yourwayai/Pit-Viper/web"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit (for container healthchecks)")
	flag.Parse()
	if *healthcheck {
		if err := checkHealth(config.LoadFromEnv().ListenAddr); err != nil {
			log.Printf("healthcheck failed: %v", err)
			os.Exit(1)
		}
		return
	}

	cfg := config.LoadFromEnv()
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		log.Fatalf("init data dir %s: %v", cfg.DataDir, err)
	}
	if err := config.CheckDataDirFilesystem(cfg.DataDir); err != nil {
		log.Fatalf("unsafe data directory %s: %v", cfg.DataDir, err)
	}

	cipher, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyHex, filepath.Join(cfg.DataDir, ".master_key"))
	if err != nil {
		log.Fatalf("init master key: %v", err)
	}

	adminPassword := cfg.AdminPassword
	if adminPassword == "" {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			log.Fatalf("generate initial admin password: %v", err)
		}
		adminPassword = hex.EncodeToString(raw)
		log.Printf("PITVIPER_ADMIN_PASSWORD not set; generated ephemeral admin password: %s", adminPassword)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(ctx, filepath.Join(cfg.DataDir, "pit-viper.db"), storage.Options{})
	if err != nil {
		log.Fatalf("open sqlite store: %v", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			log.Printf("close sqlite store error: %v", closeErr)
		}
	}()

	if err := store.EnsureAdminUser(ctx, "admin", "admin", "env-managed"); err != nil {
		log.Fatalf("ensure admin user: %v", err)
	}

	webFS, err := web.DistFS()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}

	nonceStore := protocol.NewNonceStore(protocol.NonceTTL)
	dispatcher := alert.NewDispatcher()
	alertEngine := alert.NewEngine(store, cipher, dispatcher)

	go runMaintenanceLoop(ctx, store, nonceStore)
	go runAlertLoop(ctx, alertEngine)

	handler := api.NewRouter(api.Options{
		WebFS:           webFS,
		Store:           store,
		Cipher:          cipher,
		AdminPassword:   adminPassword,
		NonceStore:      nonceStore,
		AlertDispatcher: dispatcher,
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("pit-viper-server (%s, %s) listening on %s", version, commit, cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}

// checkHealth probes the local server's /healthz endpoint using the configured listen address.
// It is used by the distroless container healthcheck (pit-viper-server -healthcheck).
func checkHealth(listenAddr string) error {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func runMaintenanceLoop(ctx context.Context, store *storage.Store, nonces *protocol.NonceStore) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			mCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := store.DownsampleAndPrune(mCtx, now, 48*time.Hour, 30*24*time.Hour, 365*24*time.Hour); err != nil {
				log.Printf("maintenance downsample error: %v", err)
			}
			if err := store.DeleteExpiredSessions(mCtx, now.Unix()); err != nil {
				log.Printf("maintenance session prune error: %v", err)
			}
			if err := store.PruneOldProbeResults(mCtx, now.Add(-7*24*time.Hour).Unix()); err != nil {
				log.Printf("maintenance probe prune error: %v", err)
			}
			cancel()
			nonces.Prune(now)
		}
	}
}

func runAlertLoop(ctx context.Context, engine *alert.Engine) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			evalCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			if err := engine.EvaluateOnce(evalCtx, now); err != nil {
				log.Printf("alert evaluation error: %v", err)
			}
			cancel()
		}
	}
}
