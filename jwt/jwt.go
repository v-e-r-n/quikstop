package jwt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/v-e-r-n/quikstop/core"
)

type ContextKey string

const (
	// UserIDContextKey is the default context key under which user ID string is stored.
	UserIDContextKey ContextKey = "user_id"
	// ScopeIDContextKey is the context key under which an optional scope/org/squad ID is stored.
	ScopeIDContextKey ContextKey = "scope_id"
	// MinSecretLength is the minimum required HMAC-SHA256 signing secret length in bytes.
	MinSecretLength = 32
)

var (
	ErrInvalidToken = errors.New("invalid or expired token")
	ErrMissingToken = errors.New("missing authorization token")
	ErrWeakSecret   = errors.New("jwt secret must be at least 32 bytes")
)

func validateSecret(secret []byte) error {
	if len(secret) < MinSecretLength {
		return ErrWeakSecret
	}
	return nil
}

// Claims represents the standard JWT claims model.
// UserID mirrors RegisteredClaims.Subject ("sub") without emitting a duplicate JSON key.
type Claims struct {
	UserID    string `json:"-"`
	ScopeID   string `json:"scope_id,omitempty"`
	TokenType string `json:"type,omitempty"`
	jwt.RegisteredClaims
}

// Generate issues a signed HS256 JWT access token for the given user ID.
func Generate(userID string, secret []byte, ttl time.Duration, scopeID ...string) (string, error) {
	if err := validateSecret(secret); err != nil {
		return "", err
	}
	if strings.TrimSpace(userID) == "" {
		return "", errors.New("user id is required")
	}
	if ttl <= 0 {
		return "", errors.New("jwt ttl must be positive")
	}
	claims := Claims{
		UserID:    userID,
		TokenType: "access",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	if len(scopeID) > 0 && scopeID[0] != "" {
		claims.ScopeID = scopeID[0]
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(secret)
}

// GenerateRefreshToken issues a signed HS256 JWT refresh token.
func GenerateRefreshToken(userID string, secret []byte, ttl time.Duration) (string, time.Time, error) {
	if err := validateSecret(secret); err != nil {
		return "", time.Time{}, err
	}
	if strings.TrimSpace(userID) == "" {
		return "", time.Time{}, errors.New("user id is required")
	}
	if ttl <= 0 {
		return "", time.Time{}, errors.New("jwt ttl must be positive")
	}
	expiresAt := time.Now().Add(ttl)
	claims := Claims{
		UserID:    userID,
		TokenType: "refresh",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(secret)
	return signed, expiresAt, err
}

func verifyRaw(tokenStr string, secret []byte) (*Claims, error) {
	if err := validateSecret(secret); err != nil {
		return nil, err
	}
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return secret, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil {
		return nil, ErrInvalidToken
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid || strings.TrimSpace(claims.Subject) == "" || claims.ExpiresAt == nil {
		return nil, ErrInvalidToken
	}
	claims.UserID = claims.Subject
	return claims, nil
}

// Verify parses and verifies a JWT access token string against the given HMAC secret.
// Refresh tokens and tokens missing required claims (sub, exp, type="access") are rejected.
func Verify(tokenStr string, secret []byte) (*Claims, error) {
	claims, err := verifyRaw(tokenStr, secret)
	if err != nil {
		if errors.Is(err, ErrWeakSecret) {
			return nil, ErrWeakSecret
		}
		return nil, ErrInvalidToken
	}
	if claims.TokenType != "access" {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// VerifyRefreshToken validates that the token is valid, unexpired, and has type "refresh".
func VerifyRefreshToken(tokenStr string, secret []byte) (string, error) {
	claims, err := verifyRaw(tokenStr, secret)
	if err != nil {
		if errors.Is(err, ErrWeakSecret) {
			return "", ErrWeakSecret
		}
		return "", fmt.Errorf("invalid refresh token: %w", ErrInvalidToken)
	}
	if claims.TokenType != "refresh" {
		return "", fmt.Errorf("not a refresh token: %w", ErrInvalidToken)
	}
	return claims.UserID, nil
}

// MiddlewareOption configures the Auth middleware.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	scopeHeaders []string
	scopeParams  []string
	queryToken   bool
}

// WithScopeHeaders sets headers to inspect for scope/tenant/org/squad ID extraction.
func WithScopeHeaders(headers ...string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.scopeHeaders = headers
	}
}

// WithScopeQueryParams sets query parameter keys to inspect for scope/tenant/org/squad ID.
func WithScopeQueryParams(params ...string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.scopeParams = params
	}
}

// WithQueryToken enables extracting JWT tokens from the ?token= URL query parameter
// (for SSE EventSource / WebSocket endpoints that cannot set Authorization headers).
func WithQueryToken() MiddlewareOption {
	return func(c *middlewareConfig) {
		c.queryToken = true
	}
}

// WithoutQueryToken disables extracting JWT tokens from ?token= URL query parameter.
func WithoutQueryToken() MiddlewareOption {
	return func(c *middlewareConfig) {
		c.queryToken = false
	}
}

// Middleware returns an HTTP authentication middleware validating HS256 JWT tokens.
// By default, tokens are read only from Authorization: Bearer headers (use WithQueryToken
// to opt in to ?token=), and ScopeID is populated strictly from signed JWT claims (use
// WithScopeHeaders / WithScopeQueryParams to opt in to request-supplied scope fallbacks).
func Middleware(secret []byte, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := middlewareConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}
	secretCopy := make([]byte, len(secret))
	copy(secretCopy, secret)
	if len(secretCopy) < MinSecretLength {
		core.Logger().Warn("jwt.Middleware initialized with secret shorter than MinSecretLength; all requests will be rejected",
			"component", "jwt",
			"min_bytes", MinSecretLength,
		)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenStr := ""

			// 1. Check strict Authorization: Bearer <token>
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if authHeader != "" {
				parts := strings.SplitN(authHeader, " ", 2)
				if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
					tokenStr = strings.TrimSpace(parts[1])
				}
			}

			// 2. Fallback to ?token= query parameter (SSE EventSource / WebSockets)
			if tokenStr == "" && cfg.queryToken {
				tokenStr = r.URL.Query().Get("token")
			}

			if tokenStr == "" {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			claims, err := Verify(tokenStr, secretCopy)
			if err != nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			// Extract scope / org ID
			scopeID := claims.ScopeID
			if scopeID == "" {
				for _, h := range cfg.scopeHeaders {
					if val := r.Header.Get(h); val != "" {
						scopeID = val
						break
					}
				}
			}
			if scopeID == "" {
				for _, p := range cfg.scopeParams {
					if val := r.URL.Query().Get(p); val != "" {
						scopeID = val
						break
					}
				}
			}

			ctx := context.WithValue(r.Context(), UserIDContextKey, claims.UserID)
			if scopeID != "" {
				ctx = context.WithValue(ctx, ScopeIDContextKey, scopeID)
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// UserIDFromContext retrieves the authenticated user ID string from context.
func UserIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val, ok := ctx.Value(UserIDContextKey).(string); ok {
		return val
	}
	return ""
}

// ScopeIDFromContext retrieves the scope / org / squad ID string from context.
func ScopeIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if val, ok := ctx.Value(ScopeIDContextKey).(string); ok {
		return val
	}
	return ""
}
