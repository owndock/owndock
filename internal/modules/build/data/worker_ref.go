package data

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/owndock/owndock/internal/modules/build/biz"
)

// An optional loopback SSH forward to a worker that holds private Git access.
// Pin all identifiers. Never send credentials, a destination URL or a command.
func workerRef(ctx context.Context, s biz.SourceRepository, c *biz.RepositoryCredential, ref, expected string) (biz.SourceRevision, error, bool) {
	pin := os.Getenv("OWNDOCK_WORKER_SOURCE_ID")
	if pin == "" || s.ID != pin {
		return biz.SourceRevision{}, nil, false
	}
	failed := func() (biz.SourceRevision, error, bool) {
		return biz.SourceRevision{}, biz.ErrRevisionResolveUnavailable, true
	}
	key := os.Getenv("OWNDOCK_WORKER_REF_KEY")
	if len(key) < 32 || c == nil || c.ID == "" || c.ID != s.CredentialID || c.ProjectID != s.ProjectID || c.ID != os.Getenv("OWNDOCK_WORKER_CREDENTIAL_ID") || s.RepositoryURL != os.Getenv("OWNDOCK_WORKER_REPO_URL") || (!strings.HasPrefix(ref, "refs/heads/") && !strings.HasPrefix(ref, "refs/tags/")) {
		return failed()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:19846/ref?"+url.Values{"ref": {ref}}.Encode(), nil)
	if err != nil {
		return failed()
	}
	req.Header.Set("Authorization", "Bearer "+key)
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return failed()
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return biz.SourceRevision{}, biz.ErrRevisionNotFound, true
	}
	if resp.StatusCode != 200 {
		return failed()
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 41))
	if err != nil || len(b) != 40 {
		return failed()
	}
	rev, err := biz.NewSourceRevision(s.ID, ref, string(b))
	if err != nil || string(b) == strings.Repeat("0", 40) {
		return failed()
	}
	if expected != "" && !strings.EqualFold(string(b), expected) {
		return biz.SourceRevision{}, biz.ErrRevisionMismatch, true
	}
	return rev, nil, true
}
