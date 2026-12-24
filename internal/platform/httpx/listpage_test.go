package httpx

import (
	"encoding/json"
	"github.com/owndock/owndock/internal/shared/listpage"
	"net/http/httptest"
	"testing"
)

func TestResourcePages(t *testing.T) {
	const path = "/hosts?limit=1&eligibility=online&q=foo"
	w := httptest.NewRecorder()
	r, page, ok := ReadListPage(w, httptest.NewRequest("GET", path, nil), "managed_hosts")
	q, scoped := listpage.From(r.Context(), "managed_hosts")
	if !ok || !scoped || q.Eligibility != "online" || q.Search != "foo" {
		t.Fatal(q)
	}
	if _, other := listpage.From(r.Context(), "projects"); other {
		t.Fatal("leaked into related collection")
	}
	WriteListPage(w, page, []string{"host1", "host2"}, func(s string) string { return s })
	var out struct {
		Items  []string
		Cursor string `json:"next_cursor"`
	}
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Items) != 1 || out.Cursor == "" {
		t.Fatal(w.Body)
	}
	r, _, ok = ReadListPage(w, httptest.NewRequest("GET", path+"&cursor="+out.Cursor, nil), "managed_hosts")
	q, _ = listpage.From(r.Context(), "managed_hosts")
	if !ok || q.After != "host1" {
		t.Fatal(q)
	}
	for _, url := range []string{"/hosts?limit=0", "/hosts?limit=101", "/hosts?q=a&q=b", "/hosts?q=%00", "/hosts?eligibility=ready", "/hosts?cursor=" + out.Cursor, path + "&cursor=invalid"} {
		bad := httptest.NewRecorder()
		if _, _, valid := ReadListPage(bad, httptest.NewRequest("GET", url, nil), "managed_hosts"); valid || bad.Code != 400 {
			t.Fatal(url)
		}
	}
	legacy := httptest.NewRecorder()
	_, page, ok = ReadListPage(legacy, httptest.NewRequest("GET", "/hosts", nil), "managed_hosts")
	WriteListPage(legacy, page, []string{"a", "b"}, func(s string) string { return s })
	if !ok || legacy.Body.String() != "{\"items\":[\"a\",\"b\"]}\n" {
		t.Fatal(legacy.Body)
	}
}
