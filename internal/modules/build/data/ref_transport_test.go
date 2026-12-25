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

func TestRefRecovery(t *testing.T) {
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	t.Setenv("OWNDOCK_WORKER_REF_STANDBY", "1")
	for _, code := range []int{0, 502, 503, 504, 403, 404, 429, 200} {
		count := 0
		http.DefaultTransport = refTransport(func(r *http.Request) (*http.Response, error) {
			count++
			if r.URL.Port() != []string{"19846", "19847"}[count-1] {
				t.Fatal("wrong port")
			}
			status := code
			if count == 2 {
				status = 200
			}
			if status == 0 {
				return nil, io.EOF
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})
		_, status := readWorkerRef(t.Context(), "refs/heads/main", "test")
		if code == 0 || code >= 502 {
			if status != 200 || count != 2 {
				t.Fatal(code)
			}
		} else if status != code || count != 1 {
			t.Fatal(code)
		}
	}
}
