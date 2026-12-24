package httpx

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/owndock/owndock/internal/shared/listpage"
)

// A cursor is only a position. Authorization is repeated for every page.
type ListPage struct {
	limit int
	scope string
}

func ReadListPage(w http.ResponseWriter, r *http.Request, collection string) (*http.Request, ListPage, bool) {
	v, err := url.ParseQuery(r.URL.RawQuery)
	bad := func() (*http.Request, ListPage, bool) {
		ErrorRequest(w, r, http.StatusBadRequest, "invalid_search")
		return r, ListPage{}, false
	}
	if err != nil {
		return bad()
	}
	if !v.Has("limit") && !v.Has("cursor") && !v.Has("q") && !v.Has("id") && !v.Has("eligibility") {
		return r, ListPage{}, true
	}
	for _, key := range []string{"limit", "cursor", "q", "id", "eligibility", "application_id", "environment_id"} {
		if len(v[key]) > 1 || !utf8.ValidString(v.Get(key)) || strings.ContainsRune(v.Get(key), 0) {
			return bad()
		}
	}
	q := listpage.Query{Collection: collection, Search: strings.TrimSpace(v.Get("q")), ID: v.Get("id"), Limit: 30}
	if v.Has("eligibility") {
		q.Eligibility = v.Get("eligibility")
		switch collection + "/" + q.Eligibility {
		case "managed_hosts/online", "managed_hosts/activeHost",
			"runtime_targets/readyAgent", "runtime_targets/ready", "source_repositories/readySource",
			"signature_trust_policies/enabled", "environments/development", "deployments/succeeded":
		default:
			return bad()
		}
	}
	if collection == "environments" {
		q.ApplicationID = v.Get("application_id")
	}
	if v.Has("limit") {
		q.Limit, err = strconv.Atoi(v.Get("limit"))
	}
	if err != nil || q.Limit < 1 || q.Limit > 100 || utf8.RuneCountInString(v.Get("q")) > 160 || len(q.ID) > 256 || (v.Has("id") && q.ID == "") {
		return bad()
	}
	raw := v.Get("cursor")
	v.Del("cursor")
	digest := sha256.Sum256([]byte(r.URL.Path + "?" + v.Encode()))
	p := ListPage{limit: q.Limit, scope: base64.RawURLEncoding.EncodeToString(digest[:16]) + "."}
	if len(raw) > 512 || (r.URL.Query().Has("cursor") && !strings.HasPrefix(raw, p.scope)) {
		return bad()
	}
	if raw != "" {
		id, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, p.scope))
		if e != nil || len(id) == 0 || len(id) > 256 || !utf8.Valid(id) || strings.ContainsRune(string(id), 0) {
			return bad()
		}
		q.After = string(id)
	}
	return r.WithContext(listpage.With(r.Context(), q)), p, true
}

func WriteListPage[T any](w http.ResponseWriter, p ListPage, items []T, id func(T) string) {
	out := map[string]any{}
	if p.limit > 0 {
		out["next_cursor"] = ""
		if len(items) > p.limit {
			items = items[:p.limit]
			out["next_cursor"] = p.scope + base64.RawURLEncoding.EncodeToString([]byte(id(items[len(items)-1])))
		}
	}
	out["items"] = items
	JSON(w, http.StatusOK, out)
}
