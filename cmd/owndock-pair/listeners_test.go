package main

import (
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDynamicRelayAndRelease(t *testing.T) {
	p := pool{live: map[int]*liveRoute{}, listeners: map[int]net.Listener{}}
	if p.allocate(20993) != nil || p.allocate(21064) != nil {
		t.Fatal("reserved port")
	}
	var l *liveRoute
	port := 21000
	for ; port <= 21063; port++ {
		if l = p.allocate(port); l != nil {
			break
		}
	}
	if l == nil {
		t.Fatal("cannot allocate loopback")
	}
	defer p.release(port)
	k := strings.Repeat("a", 32)
	l.snapshot.Store(&state{RouteKey: k, Local: "127.0.0.1:1", Updated: time.Now().Unix()})
	p.exports.Store(k, l)
	for path, want := range map[string]int{"/" + k + "/.owndock-ready": 204, "/" + strings.Repeat("b", 32) + "/.owndock-ready": 503, "/": 503} {
		w := httptest.NewRecorder()
		p.dispatch(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("got %d for %s", w.Code, path)
		}
	}
	p.release(port)
	if p.allocate(port) == nil {
		t.Fatal("unable to reclaim port")
	}
}
