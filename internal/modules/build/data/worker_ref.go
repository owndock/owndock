package data

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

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
	b, status := readWorkerRef(ctx, ref, key)
	if status == http.StatusNotFound {
		return biz.SourceRevision{}, biz.ErrRevisionNotFound, true
	}
	if status != http.StatusOK || len(b) != 40 {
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

// Retry only a read, never the build. The alternate is a separately supervised
// loopback forward to the same pinned resolver and requires explicit opt-in.
func readWorkerRef(ctx context.Context, ref, key string) ([]byte, int) {
	client := http.Client{Timeout: 4500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	port := "19846"
	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 1 {
			select {
			case <-ctx.Done():
				return nil, 0
			case <-time.After(150 * time.Millisecond):
			}
			if os.Getenv("OWNDOCK_WORKER_REF_STANDBY") == "1" {
				port = "19847"
			}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/ref?"+url.Values{"ref": {ref}}.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 41))
		resp.Body.Close()
		switch resp.StatusCode {
		case 502, 503, 504:
			continue
		case 200:
			if err != nil {
				continue
			}
		}
		return b, resp.StatusCode
	}
	return nil, 0
}
