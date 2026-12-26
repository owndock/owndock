package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testEngine(t testing.TB, h http.HandlerFunc) *engine {
	t.Helper()
	dir, err := os.MkdirTemp("", "od")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := dir + "/d"
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(h)
	server.Listener.Close()
	server.Listener = l
	server.Start()
	e := newEngine(socket)
	localEngine = e
	t.Cleanup(func() { localEngine = nil; e.client.CloseIdleConnections(); server.Close() })
	return e
}
func TestEngineRead(t *testing.T) {
	cid := strings.Repeat("a", 64)
	image := "sha256:" + cid
	name := "od-web-" + cid[:32]
	e := testEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("write")
		}
		switch r.URL.Path {
		case "/v1.45/containers/json":
			if r.URL.Query().Get("all") != "1" {
				t.Error("missing stopped containers")
			}
			fmt.Fprintf(w, `[{"Id":%q,"Names":["/%s"]}]`, cid, name)
		case "/v1.45/containers/" + cid + "/json", "/v1.45/containers/" + name + "/json":
			fmt.Fprintf(w, `{"Id":%q,"State":{"Running":true}}`, cid)
		case "/v1.45/images/" + image + "/json":
			fmt.Fprintf(w, `{"Id":%q,"Config":{"Cmd":["a"]}}`, image)
		case "/v1.45/large":
			fmt.Fprint(w, strings.Repeat(" ", (2<<20)+1))
		default:
			w.WriteHeader(404)
		}
	})
	if a, err := spareID(name); err != nil || a != cid {
		t.Fatal(a, err)
	}
	if _, err := spareID("wrong"); err == nil {
		t.Fatal("wrong spare")
	}
	if rows := inventoryBatch([]string{cid, "../", strings.Repeat("f", 64)}); len(rows) != 1 || !rows[0].State.Running {
		t.Fatal(rows)
	}
	if v, err := inspect(name); err != nil || v.ID != cid {
		t.Fatal(err)
	}
	if cfg, err := imageConfig(image); err != nil || cfg != `{"Cmd":["a"]}` {
		t.Fatal(cfg, err)
	}
	for _, ref := range []string{"tag", "sha256:" + strings.Repeat("b", 64)} {
		if _, err := imageConfig(ref); err == nil {
			t.Fatal(ref)
		}
	}
	if err := e.get("large", new(any)); err == nil {
		t.Fatal("oversize")
	}
}
func TestEngineStream(t *testing.T) {
	var reads atomic.Int32
	send := make(chan struct{})
	e := testEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/events") {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			select {
			case <-send:
				fmt.Fprintln(w, "{}")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			case <-r.Context().Done():
			}
			return
		}
		if r.URL.Query().Get("filters") != `{"label":["a=b"]}` {
			t.Error("filter")
		}
		reads.Add(1)
		fmt.Fprint(w, "[]")
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.watch(ctx)
	wait := func(n uint64) {
		t.Helper()
		for i := 0; i < 500; i++ {
			e.mu.Lock()
			gen := e.generation
			e.mu.Unlock()
			if gen >= n {
				return
			}
			time.Sleep(time.Millisecond * 5)
		}
		t.Fatal("stream timeout")
	}
	check := func(n int32) {
		t.Helper()
		if _, err := runningIDs([]string{"a=b"}); err != nil || reads.Load() != n {
			t.Fatal(n, reads.Load(), err)
		}
	}
	wait(1)
	check(1)
	check(1)
	close(send)
	wait(2)
	check(2)
	cancel()
	wait(3)
	check(3)
	check(4)
}
func TestEngineStaleList(t *testing.T) {
	var e *engine
	var count atomic.Int32
	ready := make(chan struct{})
	e = testEngine(t, func(w http.ResponseWriter, r *http.Request) {
		<-ready
		switch count.Add(1) {
		case 1:
			e.reset(true)
			fmt.Fprint(w, "[]")
		case 2:
			fmt.Fprint(w, `[{"Id":"bad"}]`)
		case 3:
			fmt.Fprint(w, "null")
		default:
			w.WriteHeader(503)
		}
	})
	e.reset(true)
	close(ready)
	if _, err := e.running(nil); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := e.running(nil); err == nil {
			t.Fatal("bad or stale list")
		}
	}
	t.Setenv("OWNDOCK_PAIR_CLI", "1")
	localEngine = nil
	initEngine()
	if localEngine != nil {
		t.Fatal("CLI opt-out")
	}
}

func TestCatalogHeartbeat(t *testing.T) {
	p := pool{dir: t.TempDir(), org: "org"}
	rows := []report{{Key: "a"}}
	check := func(now, want int64) {
		t.Helper()
		p.publish(rows, now)
		data, err := os.ReadFile(p.dir + "/pair-catalog.json")
		if err != nil || !strings.Contains(string(data), fmt.Sprintf(`"updated":%d`, want)) {
			t.Fatal(err, string(data))
		}
	}
	check(100, 100)
	check(104, 100)
	check(108, 100)
	check(112, 112)
	rows[0].Peer = true
	check(113, 113)
	check(95, 95)
}

func TestRunningListAtCapacity(t *testing.T) {
	var reads atomic.Int32
	e := testEngine(t, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		fmt.Fprint(w, "[]")
	})
	e.reset(true)
	for i := range 64 {
		e.lists[fmt.Sprint(i)] = idList{until: time.Now().Add(time.Minute)}
	}
	check := func(n int32) {
		t.Helper()
		if _, err := e.running([]string{"app=test"}); err != nil || reads.Load() != n || len(e.lists) != 64 {
			t.Fatal(err, reads.Load(), len(e.lists))
		}
	}
	check(1)
	e.lists["1"] = idList{}
	check(2)
	check(2)
}

func BenchmarkRunningCacheHit(b *testing.B) {
	e := testEngine(b, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]") })
	e.reset(true)
	labels := []string{"owndock.application=portal", "owndock.environment=production"}
	if _, err := e.running(labels); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.running(labels); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLabelCacheBoundaries(t *testing.T) {
	var reads atomic.Int32
	e := testEngine(t, func(w http.ResponseWriter, r *http.Request) { reads.Add(1); fmt.Fprint(w, "[]") })
	e.reset(true)
	for _, labels := range [][]string{nil, {}, {"a", "b"}, {"b", "a"}, {"a", "b"}} {
		if _, err := e.running(labels); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "a\x00b"} {
		if _, err := e.running([]string{bad}); err == nil {
			t.Fatal("invalid label accepted")
		}
	}
	if reads.Load() != 4 {
		t.Fatal(reads.Load())
	}
}
