package store

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// Party is a registered service allowed to call ZeroID over mTLS (table
// service_parties, migration 003). The service role can only read this table;
// AddParty/RevokeParty must be run with the owner connection (zeroid-admin).
type Party struct {
	ID           string
	Name         string
	Role         string // "portal" or "admin"
	CertSHA256   []byte
	AllowedCIDRs []netip.Prefix
	RedirectURIs []string // exact OAuth redirect URIs (client parties)
	CreatedAt    time.Time
	RevokedAt    *time.Time
}

// Allows reports whether ip is inside one of the party's allowed ranges.
func (p Party) Allows(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, c := range p.AllowedCIDRs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

const partyColumns = `id, name, role, cert_sha256, allowed_cidrs, redirect_uris, created_at, revoked_at`

func scanParty(row interface{ Scan(...any) error }) (Party, error) {
	var p Party
	err := row.Scan(&p.ID, &p.Name, &p.Role, &p.CertSHA256, &p.AllowedCIDRs, &p.RedirectURIs, &p.CreatedAt, &p.RevokedAt)
	p.RevokedAt = ptrTime(p.RevokedAt)
	return p, err
}

// GetActivePartyByCert looks up an unrevoked party by certificate
// fingerprint. Called on every request, so revocation takes effect at once.
func (s *Store) GetActivePartyByCert(ctx context.Context, certSHA256 []byte) (Party, error) {
	p, err := scanParty(s.db.QueryRow(ctx,
		`SELECT `+partyColumns+` FROM service_parties WHERE cert_sha256 = $1 AND revoked_at IS NULL`, certSHA256))
	if err != nil {
		return Party{}, notFound("get party", err)
	}
	return p, nil
}

// AddParty registers a party (owner connection only).
func (s *Store) AddParty(ctx context.Context, name, role string, certSHA256 []byte, cidrs []netip.Prefix) (Party, error) {
	p, err := scanParty(s.db.QueryRow(ctx,
		`INSERT INTO service_parties (name, role, cert_sha256, allowed_cidrs)
		 VALUES ($1, $2, $3, $4) RETURNING `+partyColumns, name, role, certSHA256, cidrs))
	if isUniqueViolation(err) {
		return Party{}, fmt.Errorf("store: party name or certificate already registered")
	}
	if err != nil {
		return Party{}, notFound("add party", err)
	}
	return p, nil
}

// GetActivePartyByName looks up an unrevoked party (OAuth client_id).
func (s *Store) GetActivePartyByName(ctx context.Context, name string) (Party, error) {
	p, err := scanParty(s.db.QueryRow(ctx,
		`SELECT `+partyColumns+` FROM service_parties WHERE name = $1 AND revoked_at IS NULL`, name))
	if err != nil {
		return Party{}, notFound("get party", err)
	}
	return p, nil
}

// SetRedirectURIs replaces a party's registered redirect URIs (owner only).
func (s *Store) SetRedirectURIs(ctx context.Context, name string, uris []string) error {
	tag, err := s.db.Exec(ctx, `UPDATE service_parties SET redirect_uris = $2 WHERE name = $1`, name, uris)
	if err != nil {
		return notFound("set redirect uris", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeParty revokes a party by name (owner connection only).
func (s *Store) RevokeParty(ctx context.Context, name string) error {
	tag, err := s.db.Exec(ctx,
		`UPDATE service_parties SET revoked_at = now() WHERE name = $1 AND revoked_at IS NULL`, name)
	if err != nil {
		return notFound("revoke party", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RestoreParty clears a revocation (owner connection only).
func (s *Store) RestoreParty(ctx context.Context, name string) error {
	tag, err := s.db.Exec(ctx, `UPDATE service_parties SET revoked_at = NULL WHERE name = $1 AND revoked_at IS NOT NULL`, name)
	if err != nil {
		return notFound("restore party", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListParties returns every party, active and revoked.
func (s *Store) ListParties(ctx context.Context) ([]Party, error) {
	rows, err := s.db.Query(ctx, `SELECT `+partyColumns+` FROM service_parties ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("store: list parties: %w", err)
	}
	parties, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Party, error) { return scanParty(r) })
	if err != nil {
		return nil, fmt.Errorf("store: list parties: %w", err)
	}
	return parties, nil
}
