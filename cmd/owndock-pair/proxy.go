package main

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"time"
)

type failedReplica struct {
	address string
	until   time.Time
}

func retryable(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(r.Body == nil || r.Body == http.NoBody) && r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
		r.Header.Get("Upgrade") == "" && r.Context().Err() == nil
}

func (l *liveRoute) proxyHandler(primary bool, ttl int64, dynamic bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := l.snapshot.Load()
		if s == nil || time.Now().Unix()-s.Updated > ttl {
			http.Error(w, "no healthy replica", 503)
			return
		}
		pool := s.destinations(primary)
		if len(pool) == 0 {
			http.Error(w, "no healthy replica", 503)
			return
		}
		if primary && dynamic {
			if s.RouteKey != "" {
				if r.URL.Path == "/"+s.RouteKey+"/.owndock-ready" {
					w.WriteHeader(204)
					return
				}
				if r.Header.Get("X-OwnDock-Route") != s.RouteKey {
					http.Error(w, "route mismatch", 503)
					return
				}
			}
			if r.URL.Path == "/.owndock-ready" {
				w.WriteHeader(204)
				return
			}
		}
		i := int((l.next.Add(1) - 1) % uint64(len(pool)))
		if bad := l.cooldown.Load(); len(pool) > 1 && bad != nil && bad.address == pool[i] && time.Now().Before(bad.until) {
			i = (i + 1) % len(pool)
		}
		l.forward(w, r, s, pool, i, !primary && dynamic, len(pool) > 1 && retryable(r))
	}
}

// Only a transport failure before the response can select another replica.
// Always rebuild internal headers from the original request for the chosen slot.
func (l *liveRoute) forward(w http.ResponseWriter, r *http.Request, s *state, pool []string, i int, slot, retry bool) {
	target := pool[i]
	req := r.Clone(r.Context())
	req.Header.Del("X-OwnDock-Route")
	if target == s.Peer && s.RouteKey != "" {
		req.Header.Set("X-OwnDock-Route", s.RouteKey)
	}
	if slot {
		w.Header().Set("X-OwnDock-Slot", strconv.Itoa(i))
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: target})
	proxy.Transport = client.Transport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		if r.Context().Err() != nil {
			return
		}
		if len(pool) > 1 {
			l.cooldown.Store(&failedReplica{target, time.Now().Add(3 * time.Second)})
		}
		// Polling replaces snapshots even when routing is unchanged.
		latest := l.snapshot.Load()
		if retry && latest != nil && latest.RouteKey == s.RouteKey && latest.Local == s.Local && latest.Peer == s.Peer && latest.Spare == s.Spare && time.Now().Unix()-latest.Updated <= 20 {
			l.forward(w, r, s, pool, (i+1)%len(pool), slot, false)
			return
		}
		http.Error(w, "replica unavailable", http.StatusBadGateway)
	}
	proxy.ServeHTTP(w, req)
}
