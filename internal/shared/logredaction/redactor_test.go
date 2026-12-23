package logredaction

import (
	"strings"
	"testing"
)

func TestRedactorRemovesStructuredAndKnownSecrets(t *testing.T) {
	redactor := New("builder", []byte("super-secret"))
	input := "https://builder:super-secret@example.test/path?token=abc Authorization: Bearer xyz password=hunter2 API_KEY=quoted OWNDOCK_TELEMETRY_PROOF=deployment-proof owndock.telemetry.proof=resource-proof Cookie: session=raw\n-----BEGIN PRIVATE KEY-----\nmaterial\n-----END PRIVATE KEY-----"
	value := redactor.Redact(input)
	for _, forbidden := range []string{"super-secret", "abc", "xyz", "hunter2", "quoted", "deployment-proof", "resource-proof", "session=raw", "material"} {
		if strings.Contains(value, forbidden) {
			t.Fatalf("redacted value contains %q: %q", forbidden, value)
		}
	}
}

func TestRedactSignedDownloadURLs(t *testing.T) {
	for _, key := range []string{"Signature", "X-Amz-Signature", "x-goog-signature", "sig"} {
		input := "GET https://cdn.example.test/layer?Expires=123&" + key + "=example-signed-value&version=2"
		want := strings.Replace(input, "example-signed-value", "[REDACTED]", 1)
		if got := New("", nil).Redact(input); got != want {
			t.Errorf("unexpected signed URL redaction for %s", key)
		}
	}
}
