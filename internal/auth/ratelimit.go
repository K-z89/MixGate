package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const DefaultMaxRateLimitRecords = 10000

type attemptRecord struct {
	failures    []time.Time
	bans        int
	bannedUntil time.Time
	lastSeen    time.Time
}

type RateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	banDuration time.Duration
	maxRecords  int
	records     map[string]*attemptRecord
	lastSweep   time.Time
	nowFunc     func() time.Time
}

func NewRateLimiter(maxAttempts int, window time.Duration, banDuration time.Duration) *RateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	if banDuration <= 0 {
		banDuration = 5 * time.Minute
	}
	now := time.Now()
	return &RateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		banDuration: banDuration,
		maxRecords:  DefaultMaxRateLimitRecords,
		records:     make(map[string]*attemptRecord),
		lastSweep:   now,
		nowFunc:     time.Now,
	}
}

func (rl *RateLimiter) SetClock(fn func() time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.nowFunc = fn
	rl.lastSweep = fn()
}

func (rl *RateLimiter) SetMaxRecords(max int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if max > 0 {
		rl.maxRecords = max
	}
}

func (rl *RateLimiter) Len() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.records)
}

func (rl *RateLimiter) retentionLocked() time.Duration {
	retention := rl.window
	if rl.banDuration*16 > retention {
		retention = rl.banDuration * 16
	}
	if retention > 24*time.Hour {
		retention = 24 * time.Hour
	}
	return retention
}

func (rl *RateLimiter) sweepLocked(now time.Time) {
	for key, rec := range rl.records {
		if !rec.bannedUntil.IsZero() && now.Before(rec.bannedUntil) {
			continue
		}
		keepFor := rl.window
		if rec.bans > 0 {
			keepFor = rl.retentionLocked()
		}
		if now.Sub(rec.lastSeen) > keepFor {
			delete(rl.records, key)
		}
	}
	rl.lastSweep = now
}

func (rl *RateLimiter) evictOldestLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for key, rec := range rl.records {
		if !rec.bannedUntil.IsZero() && now.Before(rec.bannedUntil) {
			continue
		}
		if first || rec.lastSeen.Before(oldestTime) {
			oldestKey = key
			oldestTime = rec.lastSeen
			first = false
		}
	}
	if oldestKey != "" {
		delete(rl.records, oldestKey)
	}
}

func (rl *RateLimiter) pruneFailuresLocked(rec *attemptRecord, now time.Time) {
	cutoff := now.Add(-rl.window)
	kept := rec.failures[:0]
	for _, failedAt := range rec.failures {
		if failedAt.After(cutoff) {
			kept = append(kept, failedAt)
		}
	}
	rec.failures = kept
}

func (rl *RateLimiter) IsBlocked(key string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFunc()
	if now.Sub(rl.lastSweep) >= rl.window {
		rl.sweepLocked(now)
	}
	rec, ok := rl.records[key]
	if !ok {
		return false, 0
	}
	if !rec.bannedUntil.IsZero() && now.Before(rec.bannedUntil) {
		return true, rec.bannedUntil.Sub(now)
	}
	return false, 0
}

func (rl *RateLimiter) IsBlockedAny(keys ...string) (bool, time.Duration) {
	var longest time.Duration
	blocked := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		if isBlocked, retryAfter := rl.IsBlocked(key); isBlocked {
			blocked = true
			if retryAfter > longest {
				longest = retryAfter
			}
		}
	}
	return blocked, longest
}

func (rl *RateLimiter) RecordFailure(key string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowFunc()
	if now.Sub(rl.lastSweep) >= rl.window || len(rl.records) >= rl.maxRecords {
		rl.sweepLocked(now)
	}
	rec, ok := rl.records[key]
	if !ok {
		if len(rl.records) >= rl.maxRecords {
			rl.evictOldestLocked(now)
		}
		rec = &attemptRecord{}
		rl.records[key] = rec
	}
	if !rec.bannedUntil.IsZero() && now.Before(rec.bannedUntil) {
		rec.lastSeen = now
		return true, rec.bannedUntil.Sub(now)
	}
	rl.pruneFailuresLocked(rec, now)
	rec.failures = append(rec.failures, now)
	rec.lastSeen = now
	if len(rec.failures) >= rl.maxAttempts {
		shift := rec.bans
		if shift > 4 {
			shift = 4
		}
		duration := rl.banDuration << shift
		if duration > 24*time.Hour {
			duration = 24 * time.Hour
		}
		rec.bans++
		rec.bannedUntil = now.Add(duration)
		rec.failures = nil
		return true, duration
	}
	return false, 0
}

func (rl *RateLimiter) RecordFailureAll(keys ...string) (bool, time.Duration) {
	var longest time.Duration
	banned := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		if isBanned, duration := rl.RecordFailure(key); isBanned {
			banned = true
			if duration > longest {
				longest = duration
			}
		}
	}
	return banned, longest
}

func (rl *RateLimiter) Reset(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.records, key)
}

func (rl *RateLimiter) ResetAll(keys ...string) {
	for _, key := range keys {
		if key != "" {
			rl.Reset(key)
		}
	}
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(strings.TrimSpace(r.RemoteAddr), "[]")
}

func validIPString(raw string) string {
	candidate := strings.Trim(strings.TrimSpace(raw), "[]")
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.String()
	}
	return ""
}

func ClientIP(r *http.Request) string {
	return ClientIPWithTrustedProxies(r, trustedProxiesFromEnv())
}
