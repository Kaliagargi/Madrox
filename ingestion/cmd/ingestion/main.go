package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/Kaliagargi/Madrox/ingestion/internal/ingestion"
)

func main() {
	cfg, err := ingestion.LoadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	scanner, err := ingestion.NewClamdScanner(cfg.ClamdNetwork, cfg.ClamdAddress, cfg.ScanTimeout)
	if err != nil {
		log.Fatalf("init scanner: %v", err)
	}

	keyProvider, err := ingestion.NewLocalKeyProvider(cfg.KEKRef, cfg.KEK)
	clear(cfg.KEK)
	if err != nil {
		log.Fatalf("init key provider: %v", err)
	}

	sealer, err := ingestion.NewEnvelopeSealer(keyProvider)
	if err != nil {
		log.Fatalf("init sealer: %v", err)
	}

	store, err := ingestion.NewFileStore(cfg.StoreDir)
	if err != nil {
		log.Fatalf("init file store: %v", err)
	}

	svc, err := ingestion.NewService(scanner, sealer, store, cfg.Limits)
	if err != nil {
		log.Fatalf("init service: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           ingestion.NewHandler(svc),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("madrox ingestion listening on %s (clamd=%s://%s)", cfg.ListenAddr, cfg.ClamdNetwork, cfg.ClamdAddress)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("http server error: %v", err)
		}
	case <-ctx.Done():
		log.Printf("shutting down ingestion server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("graceful shutdown failed: %v", err)
		}
	}
}
