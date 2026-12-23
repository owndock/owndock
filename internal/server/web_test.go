package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWebFallback(t *testing.T) {
	d := t.TempDir()
	t.Setenv("OWNDOCK_WEB_DIR", d)
	if err := os.WriteFile(filepath.Join(d, "index.html"), []byte("app"), 0600); err != nil {
		t.Fatal(err)
	}
	h := webFallback(http.NotFoundHandler())
	for path, code := range map[string]int{"/": 200, "/settings": 200, "/api/v1/unknown": 404, "/assets/missing.js": 404, "/../secret": 404} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s got %d", path, w.Code)
		}
	}
}
