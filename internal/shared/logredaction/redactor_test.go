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
