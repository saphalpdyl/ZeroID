// Command seed creates fictional test accounts for demos (Samip).
//
//	DATABASE_URL=... SEED_PASSWORD=... go run ./cmd/seed
//
// Accounts (all fictional):
//
//	alice@zeroid.test  verified    – main demo user
//	bob@zeroid.test    verified    – second user, for access-control demos
//	carol@zeroid.test  unverified  – shows the "verify your email" path
//
// The password comes from SEED_PASSWORD so nothing is hard-coded. Running it
// twice is safe: existing accounts are skipped.
//
// TOTP is NOT seeded: the secret must be encrypted with the AES key owned by
// the core service, so users enroll their authenticator through the app.
//
// Passwords are hashed with secure.HashPassword, the same Argon2id helper the
// identity service uses, so seeded accounts log in exactly like real ones.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"zeroid/secure"
	"zeroid/store"
	"zeroid/validation"
)

var accounts = []struct {
	email    string
	verified bool
}{
	{"alice@zeroid.test", true},
	{"bob@zeroid.test", true},
	{"carol@zeroid.test", false},
}

func main() {
	dbURL, password := os.Getenv("DATABASE_URL"), os.Getenv("SEED_PASSWORD")
	if dbURL == "" || password == "" {
		log.Fatal("set DATABASE_URL and SEED_PASSWORD (see .env.example)")
	}
	if err := validation.Password(password); err != nil {
		log.Fatalf("SEED_PASSWORD: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := store.New(ctx, dbURL)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()

	for _, a := range accounts {
		hash, err := secure.HashPassword(ctx, password)
		if err != nil {
			log.Fatal(err)
		}
		u, err := s.CreateUser(ctx, a.email, hash)
		if errors.Is(err, store.ErrEmailTaken) {
			fmt.Printf("exists   %s\n", a.email)
			continue
		}
		if err != nil {
			log.Fatalf("%s: %v", a.email, err)
		}
		if a.verified {
			if err := s.MarkEmailVerified(ctx, u.ID); err != nil {
				log.Fatalf("%s: %v", a.email, err)
			}
		}
		_ = s.LogEvent(ctx, store.Event{UserID: u.ID, Email: a.email, Type: store.EventRegister, Success: true,
			Detail: map[string]any{"source": "seed"}})
		fmt.Printf("created  %s (verified=%v)\n", a.email, a.verified)
	}
}
