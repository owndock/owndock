package data

import (
	"encoding/base64"
	"testing"
)

func TestAuthenticatorEncryptionAndLegacyFallback(t *testing.T) {
	t.Setenv("OWNDOCK_ADMIN_TOTP_test", "old")
	var e enrollment
	if secret, err := e.secret("test"); err != nil || secret != "old" {
		t.Fatal("legacy binding unavailable")
	}
	e.Managed = true
	if secret, err := e.secret("test"); err != nil || secret != "" {
		t.Fatal("unbinding restored legacy secret")
	}
	t.Setenv("OWNDOCK_TERMINAL_TOTP_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	c, err := enrollmentCipher()
	if err != nil {
		t.Fatal(err)
	}
	e.Active = c.Seal(nil, nil, []byte("new"), []byte("test"))
	if secret, err := e.secret("test"); err != nil || secret != "new" {
		t.Fatal("wrong binding")
	}
	if _, err := e.secret("different"); err == nil {
		t.Fatal("cross-account ciphertext accepted")
	}
	e.Active[0] ^= 1
	if _, err := e.secret("test"); err == nil {
		t.Fatal("modified ciphertext accepted")
	}
}
