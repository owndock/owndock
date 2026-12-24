package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type dockerTransport func(*http.Request) (*http.Response, error)

func (f dockerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestCollectorRetryAndCounters(t *testing.T) {
	prev := engine
	defer func() { engine = prev }()
	var frames bytes.Buffer
	for _, s := range []string{"bad", "2025-01-01T00:00:00Z hello\n"} {
		frames.Write([]byte{1, 0, 0, 0})
		binary.Write(&frames, binary.BigEndian, uint32(len(s)))
		frames.WriteString(s)
	}
	frames.Write(make([]byte, 8))
	engine = &http.Client{Transport: dockerTransport(func(r *http.Request) (*http.Response, error) {
		body := `{"cpu_stats":{"system_cpu_usage":200,"online_cpus":2,"cpu_usage":{"total_usage":25}},"memory_stats":{"Usage":21},"networks":{"a":{"rx_bytes":3},"b":{"rx_bytes":4}}}`
		if strings.HasSuffix(r.URL.Path, "logs") {
			body = frames.String()
		}
		return &http.Response{Body: io.NopCloser(strings.NewReader(body)), StatusCode: 200}, nil
	})}
	c := container{ID: "one"}
	m := map[string]string{"id": "one"}
	var b strings.Builder
	if scrape(c, m, &b, cpu{System: 100}).System != 200 || !strings.Contains(b.String(), `container_cpu_utilization{id="one"} 0.5`) || !strings.Contains(b.String(), `rx_bytes{id="one"} 7`) {
		t.Fatal(b.String())
	}
	for _, status := range []int{503, 204} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if !bytes.Contains(body, []byte("hello")) || bytes.Contains(body, []byte("bad")) {
				t.Error("bad log payload")
			}
			w.WriteHeader(status)
		}))
		next := logs(c, m, s.URL, 1)
		s.Close()
		want := int64(1)
		if status == 204 {
			want = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()
		}
		if next != want || logs(c, m, s.URL, want) != want {
			t.Fatal(status, next)
		}
	}
}
func TestScrapeCycle(t *testing.T) {
	prev := engine
	defer func() { engine = prev }()
	org := strings.Repeat("a", 32)
	c := container{ID: org + org, Labels: map[string]string{}}
	for _, k := range strings.Fields("organization application environment project managed_host release deployment runtime_target") {
		c.Labels["net.owndock."+k+"_id"] = org
	}
	rows, _ := json.Marshal([]container{c, {}})
	engine = &http.Client{Transport: dockerTransport(func(r *http.Request) (*http.Response, error) {
		body := "{}"
		status := 200
		if r.URL.Path == "/containers/json" {
			body = string(rows)
		}
		if strings.HasSuffix(r.URL.Path, "logs") {
			status = 503
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cpus, cursors := collect(org, "", nil, nil)
	if len(cpus) != 1 || cursors[c.ID] == 0 {
		t.Fatal("state")
	}
	for path, status := range map[string]int{"/": 404, "/metrics": 200} {
		w := httptest.NewRecorder()
		serveMetrics(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status || status == 200 && !strings.Contains(w.Body.String(), c.ID) {
			t.Fatal(w.Code)
		}
	}
}
func TestEngineOffline(t *testing.T) {
	prev := engine
	defer func() { engine = prev }()
	engine = &http.Client{Transport: dockerTransport(func(r *http.Request) (*http.Response, error) { return nil, io.EOF })}
	if logs(container{}, nil, "", 123) != 123 || scrape(container{}, nil, nil, cpu{System: 42}).System != 42 {
		t.Fatal("lost cursor")
	}
}
func TestTruncatedLogFrame(t *testing.T) {
	old := engine
	defer func() { engine = old }()
	for _, body := range []string{"", "\x01\x00\x00\x00\x00\x00\x00\x10x"} {
		engine = &http.Client{Transport: dockerTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		if logs(container{}, nil, "", 7) != 7 {
			t.Fatal("cursor advanced")
		}
	}
}
