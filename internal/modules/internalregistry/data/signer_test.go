package data

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
)

func TestJWTSignerProducesDistributionClaimsAndValidSignature(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	signer := &JWTSigner{
		privateKey: privateKey, certificate: "certificate-chain", keyID: "key-1",
		newID: func() (string, error) { return "token-1", nil },
	}
	issuedAt := time.Date(2026, 10, 3, 1, 0, 0, 0, time.UTC)
	token, err := signer.Sign(biz.TokenAuthorization{
		Subject: "owndock_grant-1", Audience: "owndock-registry", Issuer: "owndock",
		Access:   []biz.Access{{Type: "repository", Name: "projects/project-1/api", Actions: []string{"pull", "push"}}},
		IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d", len(parts))
	}
	headerJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var header struct {
		Algorithm   string   `json:"alg"`
		KeyID       string   `json:"kid"`
		Certificate []string `json:"x5c"`
	}
	var claims struct {
		Issuer    string       `json:"iss"`
		Audience  string       `json:"aud"`
		ExpiresAt int64        `json:"exp"`
		JWTID     string       `json:"jti"`
		Access    []biz.Access `json:"access"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("decode header: %v", err)
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	if header.Algorithm != "RS256" || header.KeyID != "key-1" || len(header.Certificate) != 1 ||
		claims.Issuer != "owndock" || claims.Audience != "owndock-registry" || claims.JWTID != "token-1" ||
		claims.ExpiresAt != issuedAt.Add(5*time.Minute).Unix() || len(claims.Access) != 1 {
		t.Fatalf("header = %+v, claims = %+v", header, claims)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&privateKey.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("verify signature: %v", err)
	}
}
