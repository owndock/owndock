package service

import (
	"net/http/httptest"
	"testing"
	"time"

	sharedaudit "github.com/owndock/owndock/internal/shared/audit"
)

func TestAuditCursorRoundTrip(t *testing.T) {
	event := sharedaudit.Event{ID: "event-2", CreatedAt: time.Date(2026, 10, 3, 8, 9, 10, 123, time.UTC)}
	raw, err := encodeAuditCursor(event)
	if err != nil {
		t.Fatalf("encodeAuditCursor() error = %v", err)
	}
	cursor, err := decodeAuditCursor(raw)
	if err != nil {
		t.Fatalf("decodeAuditCursor() error = %v", err)
	}
	if cursor.ID != event.ID || !cursor.CreatedAt.Equal(event.CreatedAt) {
		t.Fatalf("cursor = %+v", cursor)
	}
	if _, err := decodeAuditCursor("not-a-cursor"); err == nil {
		t.Fatal("decodeAuditCursor() accepted invalid cursor")
	}
}

func TestParseAuditFilterValidatesBoundsAndTime(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/v1/audit-events?action=deployment.create&from=2026-10-01T00%3A00%3A00Z&to=2026-10-02T00%3A00%3A00Z&limit=25", nil)
	filter, limit, code := parseAuditFilter(request, true)
	if code != "" || limit != 25 || filter.Action != "deployment.create" || filter.Limit != 26 || filter.From == nil || filter.To == nil {
		t.Fatalf("filter = %+v, limit = %d, code = %q", filter, limit, code)
	}

	invalid := httptest.NewRequest("GET", "/api/v1/audit-events?from=2026-10-02T00%3A00%3A00Z&to=2026-10-01T00%3A00%3A00Z", nil)
	if _, _, code := parseAuditFilter(invalid, true); code != "invalid_audit_query" {
		t.Fatalf("invalid time code = %q", code)
	}

	export := httptest.NewRequest("GET", "/api/v1/audit-events/export?cursor=unexpected", nil)
	if _, _, code := parseAuditFilter(export, false); code != "invalid_audit_query" {
		t.Fatalf("export cursor code = %q", code)
	}
}
