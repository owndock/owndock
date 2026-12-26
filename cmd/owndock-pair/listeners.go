package main

import (
	"net"
	"net/http"
	"strings"
	"time"
)

// Extra listeners share one restricted SSH relay. Only local primaries are exported.
func (p *pool) dispatch(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("X-OwnDock-Route")
	if key == "" && strings.HasSuffix(r.URL.Path, "/.owndock-ready") {
		key = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/.owndock-ready")
	}
	if id.MatchString(key) {
		if value, ok := p.exports.Load(key); ok {
			value.(*liveRoute).serve(true)(w, r)
			return
		}
	}
	http.Error(w, "no route", http.StatusServiceUnavailable)
}

// Match the fixed-port pool so idle forwarded clients cannot pin a listener
// indefinitely during a rolling handoff.
func dynamicServer(l *liveRoute) *http.Server {
	return &http.Server{Handler: l.serve(false), IdleTimeout: 16 * time.Second, ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 50 * time.Second}
}

func (p *pool) allocate(port int) *liveRoute {
	if port < 21000 || port > 21063 {
		return nil
	}
	if l := p.live[port]; l != nil {
		return l
	}
	ln, err := net.Listen("tcp4", loop(port))
	if err != nil {
		return nil
	}
	l := &liveRoute{}
	srv := dynamicServer(l)
	p.live[port] = l
	p.listeners[port] = ln
	go srv.Serve(ln)
	return l
}
func (p *pool) release(port int) {
	if ln := p.listeners[port]; ln != nil {
		ln.Close()
		delete(p.listeners, port)
		delete(p.live, port)
	}
}
