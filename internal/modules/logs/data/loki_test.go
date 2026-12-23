package data

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/owndock/owndock/internal/modules/logs/biz"
)

func TestBuildLogQLEscapesEveryUserValue(t *testing.T) {
	query := buildLogQL([]string{`project"}|~".*`}, biz.Query{
		ApplicationID: `service" |= "secret`, Text: `token" |~ ".*`,
	})
	if strings.Contains(query, `project"}|~".*`) || !strings.Contains(query, `owndock_project_id=~`) ||
		!strings.Contains(query, `service_name=`) || !strings.Contains(query, `|=`) {
		t.Fatalf("unsafe or incomplete LogQL = %s", query)
	}
}

func TestEventFromLokiRedactsAndAllowlists(t *testing.T) {
	timestamp := "1790913600000000000"
	metadata := map[string]string{
		"http_method": "GET", "password": "raw", "trace_id": "trace-1",
	}
	rawTimestamp, _ := json.Marshal(timestamp)
	rawMessage, _ := json.Marshal("Authorization: Bearer secret")
	rawMetadata, _ := json.Marshal(metadata)
	event, ok := eventFromLoki("org-1", map[string]string{
		"owndock_project_id": "project-1", "service_name": "api",
	}, []json.RawMessage{rawTimestamp, rawMessage, rawMetadata})
	if !ok || event.Timestamp != time.Unix(0, 1790913600000000000).UTC() ||
		strings.Contains(event.Message, "secret") || event.Fields["http_method"] != "GET" {
		t.Fatalf("event = %#v, ok = %v", event, ok)
	}
	if _, exists := event.Fields["password"]; exists {
		t.Fatal("blocked field was returned")
	}
}
