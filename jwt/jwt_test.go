package jwt_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/v-e-r-n/quikstop/jwt"
)

var testSecret = []byte("super-secret-key-1234567890123456")

func TestGenerateAndVerify(t *testing.T) {
	token, err := jwt.Generate("user-123", testSecret, 1*time.Hour, "org-456")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	claims, err := jwt.Verify(token, testSecret)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if claims.UserID != "user-123" {
		t.Errorf("Expected UserID user-123, got: %s", claims.UserID)
	}
	if claims.ScopeID != "org-456" {
		t.Errorf("Expected ScopeID org-456, got: %s", claims.ScopeID)
	}
}

func TestVerifyExpired(t *testing.T) {
	if _, err := jwt.Generate("user-123", testSecret, -1*time.Minute); err == nil {
		t.Fatal("Expected Generate to reject negative TTL")
	}

	token, err := jwt.Generate("user-123", testSecret, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	time.Sleep(25 * time.Millisecond)

	_, err = jwt.Verify(token, testSecret)
	if err == nil {
		t.Error("Expected error for expired token, got nil")
	}
}

func TestMiddleware(t *testing.T) {
	token, _ := jwt.Generate("user-999", testSecret, 15*time.Minute)
	scopedToken, _ := jwt.Generate("user-999", testSecret, 15*time.Minute, "org-signed")

	var extractedUserID, extractedScopeID string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extractedUserID = jwt.UserIDFromContext(r.Context())
		extractedScopeID = jwt.ScopeIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	// Default middleware: ignores untrusted scope headers/params and rejects ?token=
	defaultHandler := jwt.Middleware(testSecret)(next)

	// 1. Authorization: Bearer <token> does NOT trust X-Squad-Id header by default
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Squad-Id", "squad-spoofed")
	rec := httptest.NewRecorder()
	defaultHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected status 200, got: %d", rec.Code)
	}
	if extractedUserID != "user-999" {
		t.Errorf("Expected user-999, got: %s", extractedUserID)
	}
	if extractedScopeID != "" {
		t.Errorf("Expected empty scope by default when JWT has no scope claim, got: %s", extractedScopeID)
	}

	// 2. Signed ScopeID claim is populated by default
	reqScoped := httptest.NewRequest("GET", "/test", nil)
	reqScoped.Header.Set("Authorization", "Bearer "+scopedToken)
	recScoped := httptest.NewRecorder()
	defaultHandler.ServeHTTP(recScoped, reqScoped)
	if recScoped.Code != http.StatusOK || extractedScopeID != "org-signed" {
		t.Errorf("Expected 200 with signed scope org-signed, got %d / %q", recScoped.Code, extractedScopeID)
	}

	// 3. Query param ?token= is rejected by default
	reqQuery := httptest.NewRequest("GET", "/test?token="+token, nil)
	recQuery := httptest.NewRecorder()
	defaultHandler.ServeHTTP(recQuery, reqQuery)
	if recQuery.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 when ?token= used without WithQueryToken, got: %d", recQuery.Code)
	}

	// 4. Opt-in WithQueryToken + WithScopeHeaders + WithScopeQueryParams
	optInHandler := jwt.Middleware(testSecret,
		jwt.WithQueryToken(),
		jwt.WithScopeHeaders("X-Squad-Id"),
		jwt.WithScopeQueryParams("squad_id"),
	)(next)

	req2 := httptest.NewRequest("GET", "/test?token="+token+"&squad_id=squad-beta", nil)
	rec2 := httptest.NewRecorder()
	optInHandler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Errorf("Expected status 200, got: %d", rec2.Code)
	}
	if extractedUserID != "user-999" {
		t.Errorf("Expected user-999, got: %s", extractedUserID)
	}
	if extractedScopeID != "squad-beta" {
		t.Errorf("Expected squad-beta, got: %s", extractedScopeID)
	}

	// 5. Unauthorized when token missing
	req3 := httptest.NewRequest("GET", "/test", nil)
	rec3 := httptest.NewRecorder()
	defaultHandler.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 Unauthorized, got: %d", rec3.Code)
	}
}

func TestRefreshTokens(t *testing.T) {
	token, expiresAt, err := jwt.GenerateRefreshToken("user-refresh-123", testSecret, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateRefreshToken failed: %v", err)
	}
	if expiresAt.Before(time.Now()) {
		t.Error("Expected future expiresAt")
	}

	userID, err := jwt.VerifyRefreshToken(token, testSecret)
	if err != nil {
		t.Fatalf("VerifyRefreshToken failed: %v", err)
	}
	if userID != "user-refresh-123" {
		t.Errorf("Expected user-refresh-123, got: %s", userID)
	}

	// Access token should fail refresh token verification
	accessToken, _ := jwt.Generate("user-refresh-123", testSecret, 1*time.Hour)
	_, err = jwt.VerifyRefreshToken(accessToken, testSecret)
	if err == nil {
		t.Error("Expected error when verifying access token as refresh token")
	}

	// Refresh token must NOT be accepted as an access token
	if _, err := jwt.Verify(token, testSecret); err == nil {
		t.Error("Expected error when verifying refresh token as access token")
	}
}

func TestVerifyRejectsMissingExpAndSub(t *testing.T) {
	// Token with no exp claim
	noExp := gojwt.NewWithClaims(gojwt.SigningMethodHS256, jwt.Claims{
		UserID:    "user-123",
		TokenType: "access",
	})
	noExpStr, err := noExp.SignedString(testSecret)
	if err != nil {
		t.Fatalf("sign noExp: %v", err)
	}
	if _, err := jwt.Verify(noExpStr, testSecret); err == nil {
		t.Error("Expected error for token missing exp claim")
	}

	// Token with empty sub claim
	noSub := gojwt.NewWithClaims(gojwt.SigningMethodHS256, jwt.Claims{
		UserID:    "",
		TokenType: "access",
		RegisteredClaims: gojwt.RegisteredClaims{
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	noSubStr, err := noSub.SignedString(testSecret)
	if err != nil {
		t.Fatalf("sign noSub: %v", err)
	}
	if _, err := jwt.Verify(noSubStr, testSecret); err == nil {
		t.Error("Expected error for token missing sub claim")
	}
}

func TestWeakSecretRejected(t *testing.T) {
	for _, secret := range [][]byte{nil, {}, []byte("short-secret")} {
		if _, err := jwt.Generate("user-1", secret, time.Hour); !errors.Is(err, jwt.ErrWeakSecret) {
			t.Errorf("Generate(%q): expected ErrWeakSecret, got %v", secret, err)
		}
		if _, _, err := jwt.GenerateRefreshToken("user-1", secret, time.Hour); !errors.Is(err, jwt.ErrWeakSecret) {
			t.Errorf("GenerateRefreshToken(%q): expected ErrWeakSecret, got %v", secret, err)
		}
		tok, _ := jwt.Generate("user-1", testSecret, time.Hour)
		if _, err := jwt.Verify(tok, secret); err == nil {
			t.Errorf("Verify(%q): expected error for weak secret", secret)
		}
	}
}
