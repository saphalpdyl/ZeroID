package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// UnlockUser clears a temporary lockout (admin action).
func (s *Store) UnlockUser(ctx context.Context, userID string) error {
	tag, err := s.db.Exec(ctx,
		`UPDATE users SET failed_login_count = 0, locked_until = NULL, updated_at = now() WHERE id = $1`, userID)
	if err != nil {
		return notFound("unlock user", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AllRecentEvents returns the latest audit events across all users (admin).
func (s *Store) AllRecentEvents(ctx context.Context, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(ctx,
		`SELECT coalesce(user_id::text, ''), coalesce(email, ''), event_type, success,
		        coalesce(host(ip), ''), coalesce(user_agent, ''), coalesce(detail, '{}'::jsonb), created_at
		 FROM auth_events ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: all recent events: %w", err)
	}
	events, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Event, error) {
		var e Event
		var t string
		err := r.Scan(&e.UserID, &e.Email, &t, &e.Success, &e.IP, &e.UserAgent, &e.Detail, &e.CreatedAt)
		e.Type = EventType(t)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("store: all recent events: %w", err)
	}
	return events, nil
}
