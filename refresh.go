package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var cacheRefreshTokenScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then
	return 0
end
local revokedAt = tonumber(redis.call('GET', KEYS[4]) or '0')
if revokedAt >= tonumber(ARGV[5]) then
	return 0
end
redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[2])
redis.call('SADD', KEYS[3], ARGV[3])
if tonumber(ARGV[4]) > 0 then
	redis.call('PEXPIRE', KEYS[3], ARGV[4])
end
return 1
`)

var invalidateRefreshTokenScript = redis.NewScript(`
redis.call('SET', KEYS[1], '1', 'PX', ARGV[1])
redis.call('DEL', KEYS[2])
if KEYS[3] ~= '' then
	redis.call('SREM', KEYS[3], ARGV[2])
end
return 1
`)

var invalidateUserTokensScript = redis.NewScript(`
local tokens = redis.call('SMEMBERS', KEYS[1])
for _, t in ipairs(tokens) do
	redis.call('SET', 'revoked_refresh:' .. t, '1', 'PX', ARGV[1])
	redis.call('DEL', 'refresh:' .. t)
end
redis.call('DEL', KEYS[1])
local cur = tonumber(redis.call('GET', KEYS[2]) or '0')
local nextVal = tonumber(ARGV[2])
if nextVal > cur then
	redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[1])
elseif cur > 0 then
	redis.call('PEXPIRE', KEYS[2], ARGV[1])
end
return #tokens
`)

/*
RefreshToken represents a stored refresh token in the database.
Each refresh token is tied to a user and has an expiration time.
Tokens can be individually revoked without affecting other tokens.
*/
type RefreshToken struct {
	Token     string    `json:"token"`
	UserID    string    `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"created_at"`
}

/*
RefreshTokenConfig holds the configuration for refresh token behaviour.
Expiry is how long a refresh token remains valid (e.g. 7 days).
TokenLength is the byte length of the random token (default 32 = 64 hex chars).
*/
type RefreshTokenConfig struct {
	Expiry      time.Duration
	TokenLength int
}

/*
GenerateRefreshToken creates a new opaque refresh token for the given user,
stores it in the database, and returns the token string.
The caller should return this to the client alongside the JWT access token.
*/
func (a *Auth) GenerateRefreshToken(ctx context.Context, userID string) (string, error) {
	if userID == "" {
		return "", ErrEmptyInput
	}
	if a.storage == nil {
		return "", ErrDatabaseUnavailable
	}
	if a.refreshTokenExpiry <= 0 {
		return "", fmt.Errorf("%w: refresh token expiry not configured, use WithRefreshToken()", ErrNotInitialized)
	}

	/* Generate a cryptographically secure random token */
	tokenBytes := make([]byte, a.refreshTokenLength)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	/* Expiry is kept in UTC so it never depends on the host's time zone */
	expiresAt := time.Now().UTC().Add(a.refreshTokenExpiry)

	startedAt := strconv.FormatInt(time.Now().UnixNano(), 10)
	err := a.storage.InsertRefreshToken(ctx, token, userID, expiresAt)
	if err != nil {
		return "", fmt.Errorf("%w: failed to store refresh token: %v", ErrDatabaseUnavailable, err)
	}

	if a.redisClient != nil {
		ttlMs := a.refreshTokenExpiry.Milliseconds()
		if _, err := cacheRefreshTokenScript.Run(
			ctx,
			a.redisClient,
			[]string{"revoked_refresh:" + token, "refresh:" + token, "user_tokens:" + userID, "user_revoked_at:" + userID},
			userID, ttlMs, token, ttlMs, startedAt,
		).Result(); err != nil {
			return "", fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
	}

	return token, nil
}

/*
ValidateRefreshToken checks if a refresh token is valid (exists, not revoked, not expired).
If valid, it returns the associated user ID.
*/
func (a *Auth) ValidateRefreshToken(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", ErrEmptyInput
	}
	if a.storage == nil {
		return "", ErrDatabaseUnavailable
	}

	if a.redisClient != nil {
		cachedUser, err := a.redisClient.Get(ctx, "refresh:"+token).Result()
		if err == nil {
			return cachedUser, nil
		}
	}

	ch := a.requestGroup.DoChan("validate_refresh:"+token, func() (interface{}, error) {
		/* Use a detached context so no single caller's cancellation aborts the shared DB flight. */
		dbCtx := context.WithoutCancel(ctx)
		startedAt := strconv.FormatInt(time.Now().UnixNano(), 10)
		userID, expiresAt, revoked, err := a.storage.GetRefreshToken(dbCtx, token)
		if err != nil {
			if errors.Is(err, ErrRefreshTokenInvalid) {
				return "", ErrRefreshTokenInvalid
			}
			return "", fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
		}

		if revoked {
			return "", ErrRefreshTokenRevoked
		}

		if time.Now().After(expiresAt) {
			return "", ErrRefreshTokenExpired
		}

		if a.redisClient != nil {
			ttlMs := time.Until(expiresAt).Milliseconds()
			if ttlMs > 0 {
				_, _ = cacheRefreshTokenScript.Run(
					dbCtx,
					a.redisClient,
					[]string{"revoked_refresh:" + token, "refresh:" + token, "user_tokens:" + userID, "user_revoked_at:" + userID},
					userID, ttlMs, token, a.refreshTokenExpiry.Milliseconds(), startedAt,
				).Result()
			}
		}

		return userID, nil
	})

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		return res.Val.(string), nil
	}
}

/*
RotateRefreshToken validates the old refresh token, revokes it,
and issues a new one. This implements refresh token rotation, which
limits the damage if a token is leaked.

Returns the new token and the associated user ID.

Fix: Once new tests are merged,
add the concurrent usage test support for this function.
*/
func (a *Auth) RotateRefreshToken(ctx context.Context, oldToken string) (newToken string, userID string, err error) {
	if oldToken == "" {
		return "", "", ErrEmptyInput
	}
	if a.storage == nil {
		return "", "", ErrDatabaseUnavailable
	}

	userID, err = a.storage.ConsumeRefreshToken(ctx, oldToken)
	if err != nil {
		if errors.Is(err, ErrRefreshTokenInvalid) {
			_, expiresAt, revoked, getErr := a.storage.GetRefreshToken(ctx, oldToken)
			if getErr != nil {
				if errors.Is(getErr, ErrRefreshTokenInvalid) {
					return "", "", ErrRefreshTokenInvalid
				}
				return "", "", fmt.Errorf("%w: %v", ErrDatabaseUnavailable, getErr)
			}
			if revoked {
				return "", "", ErrRefreshTokenRevoked
			}
			if time.Now().After(expiresAt) {
				return "", "", ErrRefreshTokenExpired
			}
			return "", "", ErrRefreshTokenInvalid
		}
		return "", "", fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	if a.redisClient != nil {
		ttlMs := a.refreshTokenExpiry.Milliseconds()
		if _, err := invalidateRefreshTokenScript.Run(
			ctx,
			a.redisClient,
			[]string{"revoked_refresh:" + oldToken, "refresh:" + oldToken, "user_tokens:" + userID},
			ttlMs, oldToken,
		).Result(); err != nil {
			return "", "", fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
	}

	newToken, err = a.GenerateRefreshToken(ctx, userID)
	if err != nil {
		return "", "", err
	}

	return newToken, userID, nil
}

/*
RevokeRefreshToken marks a specific refresh token as revoked.
The token will no longer pass validation.
*/
func (a *Auth) RevokeRefreshToken(ctx context.Context, token string) error {
	if token == "" {
		return ErrEmptyInput
	}
	if a.storage == nil {
		return ErrDatabaseUnavailable
	}

	if err := a.storage.RevokeRefreshToken(ctx, token); err != nil {
		if err == ErrRefreshTokenInvalid {
			return ErrRefreshTokenInvalid
		}
		return fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	if a.redisClient != nil {
		ttlMs := a.refreshTokenExpiry.Milliseconds()
		if _, err := invalidateRefreshTokenScript.Run(
			ctx,
			a.redisClient,
			[]string{"revoked_refresh:" + token, "refresh:" + token, ""},
			ttlMs, token,
		).Result(); err != nil {
			return fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
		}
	}

	return nil
}

/*
invalidateUserRefreshTokensCache removes all cached refresh tokens for userID
and records short-lived revocation markers so in-flight validations cannot
repopulate deleted or revoked entries.
*/
func (a *Auth) invalidateUserRefreshTokensCache(ctx context.Context, userID string) error {
	if a.redisClient == nil {
		return nil
	}

	ttlMs := a.refreshTokenExpiry.Milliseconds()
	revokedAt := strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err := invalidateUserTokensScript.Run(
		ctx,
		a.redisClient,
		[]string{"user_tokens:" + userID, "user_revoked_at:" + userID},
		ttlMs, revokedAt,
	).Result(); err != nil {
		return fmt.Errorf("%w: %v", ErrRedisUnavailable, err)
	}

	return nil
}

/*
RevokeAllUserRefreshTokens revokes every refresh token for a given user.
Use this when a user changes their password or you detect suspicious activity.
*/
func (a *Auth) RevokeAllUserRefreshTokens(ctx context.Context, userID string) error {
	if userID == "" {
		return ErrEmptyInput
	}
	if a.storage == nil {
		return ErrDatabaseUnavailable
	}

	/* DB is the source of truth: revoke there first. */
	if err := a.storage.RevokeAllUserRefreshTokens(ctx, userID); err != nil {
		return fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	/* Only invalidate the cache after a successful DB write. */
	if err := a.invalidateUserRefreshTokensCache(ctx, userID); err != nil {
		return err
	}

	return nil
}

/*
CleanupExpiredRefreshTokens removes expired refresh tokens from the database.
This is called periodically by the background cleanup routine.
*/
func (a *Auth) CleanupExpiredRefreshTokens(ctx context.Context) error {
	if a.storage == nil {
		return ErrDatabaseUnavailable
	}

	if err := a.storage.CleanupExpiredRefreshTokens(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	return nil
}
