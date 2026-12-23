// Package logredaction provides the mandatory first-pass redaction shared by
// Build logs and future runtime-log collectors before durable storage.
package logredaction

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

var (
	authorization = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(?:bearer|basic)?\s*[^\s]+`)
	assignment    = regexp.MustCompile(`(?i)((?:password|passwd|token|secret|api[_-]?key|access[_-]?key|client[_-]?secret|owndock[._-]?telemetry[._-]?proof)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s]+)`)
	querySecret   = regexp.MustCompile(`(?i)([?&](?:signature|sig|x-amz-signature|x-goog-signature|password|passwd|token|secret|api[_-]?key|access[_-]?key|client[_-]?secret|owndock[._-]?telemetry[._-]?proof)=)[^&\s]+`)
	urlUserInfo   = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@`)
	privateKey    = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)
	cookie        = regexp.MustCompile(`(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+`)
)

type Redactor struct{ known []string }

// New constructs a redactor with additional exact secrets. The caller should
// dispose of the original byte slice as soon as its owning operation permits.
func New(username string, secret []byte) Redactor {
	known := make([]string, 0, 3)
	if value := string(secret); value != "" {
		known = append(known, value)
		if username != "" {
			known = append(known, username+":"+value,
				base64.StdEncoding.EncodeToString([]byte(username+":"+value)))
		}
	}
	sort.Slice(known, func(left, right int) bool { return len(known[left]) > len(known[right]) })
	return Redactor{known: known}
}

func (r Redactor) Redact(value string) string {
	value = strings.ToValidUTF8(value, "�")
	for _, secret := range r.known {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	value = privateKey.ReplaceAllString(value, "[REDACTED PRIVATE KEY]")
	value = urlUserInfo.ReplaceAllString(value, `${1}[REDACTED]@`)
	value = querySecret.ReplaceAllString(value, `${1}[REDACTED]`)
	value = authorization.ReplaceAllString(value, `${1}[REDACTED]`)
	value = cookie.ReplaceAllString(value, `${1}[REDACTED]`)
	value = assignment.ReplaceAllString(value, `${1}[REDACTED]`)
	var builder strings.Builder
	builder.Grow(len(value))
	for _, character := range value {
		if character == '\t' || !unicode.IsControl(character) {
			builder.WriteRune(character)
		}
	}
	return strings.TrimSpace(builder.String())
}
