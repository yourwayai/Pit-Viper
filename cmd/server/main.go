package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/protocol"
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

	handler := api.NewRouter(api.Options{
		WebFS:         webFS,
		Store:         store,
		Cipher:        cipher,
		AdminPassword: adminPassword,
		NonceStore:    protocol.NewNonceStore(protocol.NonceTTL),
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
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
