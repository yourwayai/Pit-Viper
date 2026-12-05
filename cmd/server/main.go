package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yourwayai/Pit-Viper/internal/server/api"
	"github.com/yourwayai/Pit-Viper/internal/server/config"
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

	webFS, err := web.DistFS()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}

	handler := api.NewRouter(api.Options{
		WebFS:         webFS,
		PublicEnabled: false,
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
