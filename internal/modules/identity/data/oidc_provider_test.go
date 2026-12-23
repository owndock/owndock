package data

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

func TestOIDCProviderUsesDiscoveryPKCENonceAndVerifiedIDToken(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	testProvider := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{
		PublicKey: privateKey.Public(), KeyID: "test-key", Algorithm: coreoidc.RS256,
	}}}
	nonce := strings.Repeat("n", 43)
	verifier := strings.Repeat("v", 43)
	var issuer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			testProvider.ServeHTTP(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != "authorization-code" || r.Form.Get("code_verifier") != verifier {
			t.Errorf("token exchange form = %v", r.Form)
			http.Error(w, "invalid grant", http.StatusBadRequest)
			return
		}
		claims := `{"iss":` + strconv.Quote(issuer) + `,"aud":"owndock-client","sub":"subject-1","exp":` +
			strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + `,"nonce":` + strconv.Quote(nonce) +
			`,"email":"owner@example.com","email_verified":true}`
		idToken := oidctest.SignIDToken(privateKey, "test-key", coreoidc.RS256, claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "provider-access-token", "token_type": "Bearer", "id_token": idToken,
		})
	}))
	defer server.Close()
	issuer = server.URL
	testProvider.SetIssuer(issuer)

	secretPath := filepath.Join(t.TempDir(), "oidc-client-secret")
	if err := os.WriteFile(secretPath, []byte("client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := NewOIDCProvider(issuer, "owndock-client", secretPath, "https://owndock.example.com/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatal(err)
	}
	provider.client = server.Client()
	state := strings.Repeat("s", 43)
	authorizationURL, err := provider.AuthorizationURL(t.Context(), state, nonce, verifier)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(authorizationURL, "state="+state) || !strings.Contains(authorizationURL, "nonce="+nonce) ||
		!strings.Contains(authorizationURL, "code_challenge_method=S256") || strings.Contains(authorizationURL, verifier) {
		t.Fatalf("authorization URL = %s", authorizationURL)
	}
	claims, err := provider.Verify(t.Context(), "authorization-code", verifier, nonce)
	if err != nil || claims.Issuer != issuer || claims.Subject != "subject-1" ||
		claims.Email != "owner@example.com" || !claims.EmailVerified {
		t.Fatalf("Verify() = %+v, %v", claims, err)
	}
	if _, err := provider.Verify(t.Context(), "authorization-code", verifier, strings.Repeat("x", 43)); err == nil {
		t.Fatal("accepted mismatched OIDC nonce")
	}
}

func TestOIDCProviderRejectsUnsafeCallback(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "oidc-client-secret")
	if err := os.WriteFile(secretPath, []byte("client-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, callback := range []string{
		"http://ops.example.com/api/v1/auth/oidc/callback",
		"https://ops.example.com/callback",
		"https://user@ops.example.com/api/v1/auth/oidc/callback",
		"https://ops.example.com/api/v1/auth/oidc/callback?next=/admin",
	} {
		if _, err := NewOIDCProvider("https://identity.example.com", "owndock", secretPath, callback); err == nil {
			t.Fatalf("unsafe callback %q was accepted", callback)
		}
	}
	if _, err := NewOIDCProvider("https://identity.example.com", "owndock", secretPath,
		"http://localhost:5173/api/v1/auth/oidc/callback"); err != nil {
		t.Fatalf("loopback callback rejected: %v", err)
	}
}

func TestReadOIDCClientSecretRejectsWritableAndMalformedFiles(t *testing.T) {
	directory := t.TempDir()
	writable := filepath.Join(directory, "writable-secret")
	if err := os.WriteFile(writable, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := readOIDCClientSecret(writable); err == nil {
		t.Fatal("group/world-writable OIDC client secret was accepted")
	}
	malformed := filepath.Join(directory, "malformed-secret")
	if err := os.WriteFile(malformed, []byte("secret\nsecond-line"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOIDCClientSecret(malformed); err == nil {
		t.Fatal("multiline OIDC client secret was accepted")
	}
}
