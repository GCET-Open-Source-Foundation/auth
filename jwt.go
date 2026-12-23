package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

/*
JWTClaims struct defines the custom claims for our JWT.
It includes the standard RegisteredClaims and adds the user ID.
*/
type JWTClaims struct {
	UserID string `json:"user_id"`
	jwt.RegisteredClaims
}

/*
GenerateToken creates a new, signed JWT for a given username.
It supports an optional variadic expiryDuration for backward compatibility.
If no duration is provided, it falls back to the configured a.jwtExpiry.
*/
func (a *Auth) GenerateToken(ctx context.Context, username string, expiryDuration ...time.Duration) (string, error) {
	if username == "" {
		return "", ErrEmptyInput
	}
	if len(a.jwtSecret) == 0 {
		return "", ErrJWTSecretMissing
	}

	/* Logic to use passed duration OR fallback to struct config */
	var duration time.Duration
	if len(expiryDuration) > 0 {
		duration = expiryDuration[0]
	} else {
		duration = a.jwtExpiry
	}

	claims := JWTClaims{
		UserID: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
			Issuer:    "gcet-auth-library",
			Subject:   username,
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	tokenString, err := token.SignedString(a.jwtSecret)
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return tokenString, nil
}

/*
ValidateToken parses a token string, validates its signature and claims,
and returns the JWTClaims if the token is valid.

It is recommended to use users.go->LoginJWT() instead, as this
function may change.
*/
func (a *Auth) ValidateToken(ctx context.Context, tokenString string) (*JWTClaims, error) {
	if len(a.jwtSecret) == 0 {
		return nil, ErrJWTSecretMissing
	}

	token, err := jwt.ParseWithClaims(tokenString, &JWTClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("%w: unexpected signing method: %v", ErrInvalidToken, token.Header["alg"])
		}
		return a.jwtSecret, nil
	})

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, fmt.Errorf("%w: %w", ErrTokenExpired, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	if claims, ok := token.Claims.(*JWTClaims); ok && token.Valid {
		return claims, nil
	}

	return nil, ErrInvalidToken
}
