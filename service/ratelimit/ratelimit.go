// Package ratelimit implements Redis-backed fixed-window counters used to
// throttle authentication endpoints per client IP and per account (slide 6:
// "Redis counters per IP and per account slow every guess").
//
// The limiter fails CLOSED: if Redis cannot be reached, Allow returns an
// error and the caller refuses the request. An attacker who knocks Redis over
// must not get unlimited guesses.
package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Rule is "at most Limit hits per Window".
type Rule struct {
	Name   string
	Limit  int64
	Window time.Duration
}

// Result describes one counted hit.
type Result struct {
	Allowed    bool
	Count      int64
	RetryAfter time.Duration
	// FirstDenied is true only for the first rejected hit in a window, so
	// the audit log records each breach once instead of every flood request.
	FirstDenied bool
}

// Limiter counts hits in Redis.
type Limiter struct {
	rdb *redis.Client
}

// New connects to Redis and checks the connection.
func New(ctx context.Context, addr, password string) (*Limiter, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     password,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
	})
	if err := rdb.Ping(ctx).Err(); err != nil {
		rdb.Close()
		return nil, fmt.Errorf("ratelimit: redis ping: %w", err)
	}
	return &Limiter{rdb: rdb}, nil
}

// Close releases the connection pool.
func (l *Limiter) Close() error { return l.rdb.Close() }

// Ping checks Redis health.
func (l *Limiter) Ping(ctx context.Context) error { return l.rdb.Ping(ctx).Err() }

// Allow counts one hit for subject under rule. The subject (an IP or email)
// is hashed so raw emails are not left in Redis.
func (l *Limiter) Allow(ctx context.Context, rule Rule, subject string) (Result, error) {
	key := "zeroid:rl:" + rule.Name + ":" + digest(subject)
	pipe := l.rdb.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.ExpireNX(ctx, key, rule.Window)
	ttl := pipe.PTTL(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil {
		return Result{}, fmt.Errorf("ratelimit: %w", err)
	}
	n := incr.Val()
	res := Result{Count: n, Allowed: n <= rule.Limit}
	if !res.Allowed {
		res.FirstDenied = n == rule.Limit+1
		res.RetryAfter = ttl.Val()
		if res.RetryAfter <= 0 {
			res.RetryAfter = rule.Window
		}
	}
	return res, nil
}

// Reset clears a counter (e.g. after an admin unlock).
func (l *Limiter) Reset(ctx context.Context, rule Rule, subject string) error {
	return l.rdb.Del(ctx, "zeroid:rl:"+rule.Name+":"+digest(subject)).Err()
}

func digest(subject string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(subject)))
	return hex.EncodeToString(sum[:16])
}
