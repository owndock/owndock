package data

import (
	"github.com/owndock/owndock/internal/modules/build/biz"
	"io"
	"net/http"
	"strings"
	"testing"
)

type refTransport func(*http.Request) (*http.Response, error)

func (f refTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestWorkerRefValidation(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	s := biz.SourceRepository{ID: "repo", ProjectID: "proj", CredentialID: "cred", RepositoryURL: "https://example.invalid/a"}
	c := &biz.RepositoryCredential{ID: s.CredentialID, ProjectID: s.ProjectID}
	key := strings.Repeat("k", 32)
	for name, v := range map[string]string{"SOURCE_ID": s.ID, "REPO_URL": s.RepositoryURL, "CREDENTIAL_ID": c.ID, "REF_KEY": key} {
		t.Setenv("OWNDOCK_WORKER_"+name, v)
	}
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		status         int
		body, expected string
		err            error
	}{
		{200, sha, sha, nil}, {404, "", "", biz.ErrRevisionNotFound}, {503, "", "", biz.ErrRevisionResolveUnavailable}, {200, sha + "a", "", biz.ErrRevisionResolveUnavailable}, {200, strings.Repeat("0", 40), "", biz.ErrRevisionResolveUnavailable}, {200, sha, "other", biz.ErrRevisionMismatch}} {
		http.DefaultTransport = refTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "127.0.0.1:19846" || r.URL.Query().Get("ref") != "refs/heads/main" || r.Header.Get("Authorization") != "Bearer "+key {
				t.Error("unexpected request")
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})
		rev, err, handled := workerRef(t.Context(), s, c, "refs/heads/main", tc.expected)
		if !handled || err != tc.err || err == nil && rev.CommitSHA != sha {
			t.Fatal(tc.status, err)
		}
	}
}
