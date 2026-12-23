package data

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/owndock/owndock/internal/modules/internalregistry/biz"
)

type tagSigner struct{}

func (tagSigner) Sign(biz.TokenAuthorization) (string, error) { return "fixture", nil }
func TestTagDeletionStopsOnRetagOrRedirect(t *testing.T) {
	for _, status := range []int{200, 307} {
		count := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count++
			if r.Method != "HEAD" || r.URL.Path != "/v2/projects/p/demo/manifests/old" {
				t.Error("unexpected request")
			}
			w.Header().Set("Docker-Content-Digest", "changed")
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(status)
		}))
		c, err := NewTagClient(tagSigner{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Remove(t.Context(), srv.URL, biz.ImageCandidate{Repository: "projects/p/demo", Tag: "old", Digest: "expected"}, biz.TokenAuthorization{})
		srv.Close()
		if err == nil || count != 1 {
			t.Fatal("unsafe deletion")
		}
	}
}
