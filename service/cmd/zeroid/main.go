// Command zeroid runs the ZeroID identity provider: the public sign-in pages
// and the internal mTLS API.
//
// Configuration comes from the environment; see service/.env.example.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"zeroid/ratelimit"
	"zeroid/secure"
	"zeroid/server"
	"zeroid/smtp"
	"zeroid/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("zeroid stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := server.ConfigFromEnv()
	if err != nil {
		return err
	}
	keys, err := secure.LoadKeyring(cfg.TOTPKeyring)
	if err != nil {
		return err
	}
	csrfKey, err := secure.LoadKeyFile(cfg.CSRFKeyFile)
	if err != nil {
		return err
	}
	mailer, err := smtp.NewSenderFromEnv()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := store.New(startCtx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	lim, err := ratelimit.New(startCtx, cfg.RedisAddr, cfg.RedisPassword)
	if err != nil {
		return err
	}
	defer lim.Close()

	srv, err := server.New(cfg, st, lim, keys, csrfKey, mailer, log)
	if err != nil {
		return err
	}
	return srv.ListenAndServe(ctx)
}
