package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

/*
RateLimiterConfig holds the configuration for the sliding-window rate limiter.
MaxRequests is the maximum number of requests allowed within the Window duration.
*/
type RateLimiterConfig struct {
	MaxRequests int
	Window      time.Duration
}

/*
RateLimiter implements an in-memory, per-key sliding-window rate limiter.
It is safe for concurrent use. Keys are typically user IDs, IP addresses, or API keys.
*/
type RateLimiter struct {
	mu       sync.Mutex
	config   RateLimiterConfig
	buckets  map[string][]time.Time
	stopOnce sync.Once
	done     chan struct{}
}

/*
NewRateLimiter creates and returns a new RateLimiter with the given config.
It starts a background goroutine that periodically evicts stale entries
to prevent unbounded memory growth.
*/
func NewRateLimiter(cfg RateLimiterConfig) (*RateLimiter, error) {
	if cfg.MaxRequests <= 0 {
		return nil, ErrInvalidInput
	}
	if cfg.Window <= 0 {
		return nil, ErrInvalidInput
	}

	rl := &RateLimiter{
		config:  cfg,
		buckets: make(map[string][]time.Time),
		done:    make(chan struct{}),
	}

	go rl.cleanup()

	return rl, nil
}

/*
Allow checks whether a request identified by key should be allowed.
It records the current timestamp and returns nil if the request is within
the configured limit, or ErrRateLimitExceeded otherwise.
*/
func (rl *RateLimiter) Allow(ctx context.Context, key string) error {
	if key == "" {
		return ErrEmptyInput
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.config.Window)

	/* Prune expired timestamps for this key */
	timestamps := rl.buckets[key]
	valid := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}

	if len(valid) >= rl.config.MaxRequests {
		rl.buckets[key] = valid
		return ErrRateLimitExceeded
	}

	rl.buckets[key] = append(valid, now)
	return nil
}

/*
Remaining returns how many requests the key has left in the current window.
*/
func (rl *RateLimiter) Remaining(ctx context.Context, key string) (int, error) {
	if key == "" {
		return 0, ErrEmptyInput
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.config.Window)

	timestamps := rl.buckets[key]
	count := 0
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			count++
		}
	}

	remaining := rl.config.MaxRequests - count
	if remaining < 0 {
		return 0, nil
	}
	return remaining, nil
}

/*
Reset clears the rate limit state for a specific key.
Useful when a user successfully authenticates and you want to clear failed-attempt counters.
*/
func (rl *RateLimiter) Reset(ctx context.Context, key string) error {
	if key == "" {
		return ErrEmptyInput
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.buckets, key)
	return nil
}

/*
Stop shuts down the background cleanup goroutine.
Call this when the RateLimiter is no longer needed.
*/
func (rl *RateLimiter) Stop() {
	rl.stopOnce.Do(func() {
		close(rl.done)
	})
}

/* cleanup periodically evicts expired timestamps to prevent memory leaks. */
func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rl.cleanPass()
		case <-rl.done:
			return
		}
	}
}

func (rl *RateLimiter) cleanPass() {
	rl.mu.Lock()
	keys := make([]string, 0, len(rl.buckets))
	for k := range rl.buckets {
		keys = append(keys, k)
	}
	rl.mu.Unlock()

	cutoff := time.Now().Add(-rl.config.Window)
	for _, key := range keys {
		rl.mu.Lock()
		if timestamps, ok := rl.buckets[key]; ok {
			valid := timestamps[:0]
			for _, ts := range timestamps {
				if ts.After(cutoff) {
					valid = append(valid, ts)
				}
			}
			if len(valid) == 0 {
				delete(rl.buckets, key)
			} else {
				rl.buckets[key] = valid
			}
		}
		rl.mu.Unlock()
	}
}

var rateLimitLuaScript = redis.NewScript(`
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local member = ARGV[4]
local clearBefore = now - window

redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, clearBefore)
local count = redis.call('ZCARD', KEYS[1])

if count >= limit then
    return 0
end

redis.call('ZADD', KEYS[1], now, member)
redis.call('PEXPIRE', KEYS[1], window)
return 1
`)

/*
RedisRateLimiter implements a Redis-backed sliding-window rate limiter.
It relies on a Lua script executed via redis.NewScript so go-redis
transparently reloads the script on NOSCRIPT errors.
*/
type RedisRateLimiter struct {
	client *redis.Client
	config RateLimiterConfig
}

/*
NewRedisRateLimiter creates and returns a new RedisRateLimiter.
It requires an initialized Auth instance to use its Redis client.
*/
func (a *Auth) NewRedisRateLimiter(cfg RateLimiterConfig) (*RedisRateLimiter, error) {
	if cfg.MaxRequests <= 0 || cfg.Window < time.Millisecond {
		return nil, ErrInvalidInput
	}
	if a.redisClient == nil {
		return nil, ErrRedisUnavailable
	}

	return &RedisRateLimiter{
		client: a.redisClient,
		config: cfg,
	}, nil
}

func (rl *RedisRateLimiter) Allow(ctx context.Context, key string) error {
	if key == "" {
		return ErrEmptyInput
	}

	now := time.Now()
	windowMs := rl.config.Window.Milliseconds()
	nowMs := now.UnixMilli()

	/* Generate a cryptographically random unique member.
	   Using time.UnixNano() is not safe on Windows where the timer resolution
	   is ~15.6 ms — two rapid calls can return the same nanosecond value,
	   causing ZADD to overwrite the existing member instead of inserting a new
	   one, silently under-counting requests and breaking the rate limit. */
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		/* Fail-closed: if we cannot generate a unique member we must deny. */
		return ErrRateLimitExceeded
	}
	member := hex.EncodeToString(raw[:])

	res, err := rateLimitLuaScript.Run(ctx, rl.client, []string{"ratelimit:" + key}, windowMs, rl.config.MaxRequests, nowMs, member).Result()
	if err != nil {
		/* Fail-closed policy: Redis unavailability must not open the door to brute-force attacks. */
		/* Callers needing fail-open must explicitly catch ErrRateLimitExceeded and inspect context. */
		return ErrRateLimitExceeded
	}

	if allowed, ok := res.(int64); ok && allowed == 1 {
		return nil
	}
	return ErrRateLimitExceeded
}

func (rl *RedisRateLimiter) Remaining(ctx context.Context, key string) (int, error) {
	if key == "" {
		return 0, ErrEmptyInput
	}

	now := time.Now()
	cutoffMs := now.UnixMilli() - rl.config.Window.Milliseconds()

	pipe := rl.client.Pipeline()
	pipe.ZRemRangeByScore(ctx, "ratelimit:"+key, "0", fmt.Sprintf("%d", cutoffMs))
	countCmd := pipe.ZCard(ctx, "ratelimit:"+key)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return 0, ErrRateLimitBackendDown
	}

	count := countCmd.Val()
	remaining := rl.config.MaxRequests - int(count)
	if remaining < 0 {
		return 0, nil
	}
	return remaining, nil
}

func (rl *RedisRateLimiter) Reset(ctx context.Context, key string) error {
	if key == "" {
		return ErrEmptyInput
	}
	err := rl.client.Del(ctx, "ratelimit:"+key).Err()
	if err != nil {
		return ErrRateLimitBackendDown
	}
	return nil
}
