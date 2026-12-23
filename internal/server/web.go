package server

import (
	"net/http"
	"os"
	"path"
	"strings"
)

// Only a packaged UI directory is served. Keep API errors and missing assets 404.
func webFallback(other http.Handler) http.Handler {
	dir := os.Getenv("OWNDOCK_WEB_DIR")
	if dir == "" {
		return other
	}
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if (r.Method != "GET" && r.Method != "HEAD") || p == "/api" || strings.HasPrefix(p, "/api/") || strings.Contains(p, "..") || strings.Contains(p, "\\") {
			other.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; worker-src 'self' blob:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if strings.HasPrefix(p, "/assets/") && path.Ext(p) != "" || p == "/favicon.svg" || p == "/dock-grid.svg" || p == "/release.json" {
			files.ServeHTTP(w, r)
			return
		}
		if p != "/" && p != "/index.html" && !strings.Contains(r.Header.Get("Accept"), "text/html") {
			other.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, path.Join(dir, "index.html"))
	})
}
