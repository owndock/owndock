// node-observer collects only managed Docker containers for one organization.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/owndock/owndock/internal/shared/logredaction"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var id = regexp.MustCompile("^[a-f0-9]{32}$")
var cid = regexp.MustCompile("^[a-f0-9]{64}$")
var engine = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
}}}
var redactor = logredaction.New("", nil)
var metrics atomic.Value

type container struct {
	ID     string
	Labels map[string]string
}

func labels(c container, org string) map[string]string {
	if !cid.MatchString(c.ID) || c.Labels["net.owndock.organization_id"] != org {
		return nil
	}
	m := map[string]string{"service_instance_id": c.ID}
	for k, v := range map[string]string{"organization_id": "owndock_organization_id", "application_id": "service_name", "environment_id": "deployment_environment_name", "project_id": "owndock_project_id", "managed_host_id": "owndock_managed_host_id", "release_id": "owndock_release_id", "deployment_id": "owndock_deployment_id", "runtime_target_id": "owndock_runtime_target_id"} {
		x := c.Labels["net.owndock."+k]
		if !id.MatchString(x) {
			return nil
		}
		m[v] = x
	}
	return m
}
func get(path string, out any) bool {
	res, e := engine.Get("http://docker/containers/" + path)
	if e != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out) == nil
}

type cpu struct {
	Usage struct {
		Total uint64 `json:"total_usage"`
	} `json:"cpu_usage"`
	System uint64 `json:"system_cpu_usage"`
	Online int    `json:"online_cpus"`
}
type stats struct {
	CPU      cpu                    `json:"cpu_stats"`
	Memory   struct{ Usage uint64 } `json:"memory_stats"`
	Networks map[string]struct {
		Rx uint64 `json:"rx_bytes"`
		Tx uint64 `json:"tx_bytes"`
	}
}

func scrape(c container, m map[string]string, out *strings.Builder, last cpu) cpu {
	var s stats
	if !get(c.ID+"/stats?stream=false&one-shot=true", &s) {
		return last
	}
	var pairs []string
	for k, v := range m {
		pairs = append(pairs, fmt.Sprintf("%s=%q", k, v))
	}
	emit := func(key string, v any) { fmt.Fprintf(out, "%s{%s} %v\n", key, strings.Join(pairs, ","), v) }
	emit("container_memory_usage_total", s.Memory.Usage)
	if last.System > 0 && s.CPU.System > last.System && s.CPU.Usage.Total >= last.Usage.Total && s.CPU.Online > 0 {
		emit("container_cpu_utilization", float64(s.CPU.Usage.Total-last.Usage.Total)*float64(s.CPU.Online)/float64(s.CPU.System-last.System))
	}
	var tx, rx uint64
	for _, n := range s.Networks {
		tx += n.Tx
		rx += n.Rx
	}
	emit("container_network_io_usage_rx_bytes", rx)
	emit("container_network_io_usage_tx_bytes", tx)
	return s.CPU
}

var sink = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func logs(c container, m map[string]string, endpoint string, since int64) int64 {
	res, e := engine.Get(fmt.Sprintf("http://docker/containers/%s/logs?stdout=1&stderr=1&timestamps=1&tail=100&since=%d", c.ID, since/1e9))
	if e != nil {
		return since
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return since
	}
	in := bufio.NewReader(io.LimitReader(res.Body, 1<<20))
	var values [][2]string
	next := since
	for {
		var header [8]byte
		if _, err := io.ReadFull(in, header[:]); err != nil {
			break
		}
		size := binary.BigEndian.Uint32(header[4:])
		if size > 65536 || header[0] < 1 || header[0] > 2 {
			break
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(in, b); err != nil {
			break
		}
		ts, msg, ok := strings.Cut(string(b), " ")
		t, err := time.Parse(time.RFC3339Nano, ts)
		if !ok || err != nil || t.UnixNano() <= since {
			continue
		}
		if t.UnixNano() > next {
			next = t.UnixNano()
		}
		values = append(values, [2]string{fmt.Sprint(t.UnixNano()), redactor.Redact(strings.TrimSpace(msg))})
	}
	if len(values) == 0 {
		return since
	}
	payload, _ := json.Marshal(map[string]any{"streams": []any{map[string]any{"stream": m, "values": values}}})
	req, _ := http.NewRequest("POST", endpoint+"/loki/api/v1/push", bytes.NewReader(payload))
	req.Header.Set("X-Scope-OrgID", m["owndock_organization_id"])
	req.Header.Set("Content-Type", "application/json")
	reply, e := sink.Do(req)
	if e != nil {
		return since
	}
	defer reply.Body.Close()
	if reply.StatusCode != 204 {
		log.Printf("Loki status %d", reply.StatusCode)
		return since
	}
	return next
}
func main() {
	org := os.Getenv("ORGANIZATION")
	endpoint := os.Getenv("LOKI")
	if !id.MatchString(org) || (endpoint != "http://127.0.0.1:3100" && endpoint != "http://127.0.0.1:13100") {
		log.Fatal("invalid settings")
	}
	metrics.Store("")
	go func() {
		log.Fatal((&http.Server{Addr: "127.0.0.1:19610", ReadHeaderTimeout: 4 * time.Second, Handler: http.HandlerFunc(serveMetrics)}).ListenAndServe())
	}()
	cpus := map[string]cpu{}
	cursors := map[string]int64{}
	for {
		cpus, cursors = collect(org, endpoint, cpus, cursors)
		time.Sleep(12 * time.Second)
	}
}

func collect(org, endpoint string, cpus map[string]cpu, cursors map[string]int64) (map[string]cpu, map[string]int64) {
	var rows []container
	var out strings.Builder
	nc := map[string]cpu{}
	nt := map[string]int64{}
	if get("json", &rows) {
		for _, c := range rows {
			m := labels(c, org)
			if m == nil {
				continue
			}
			nc[c.ID] = scrape(c, m, &out, cpus[c.ID])
			since := cursors[c.ID]
			if since == 0 {
				since = time.Now().Add(-time.Minute).UnixNano()
			}
			nt[c.ID] = logs(c, m, endpoint, since)
		}
		cpus, cursors = nc, nt
	}
	metrics.Store(out.String())
	return cpus, cursors

}

func serveMetrics(w http.ResponseWriter, r *http.Request) {

	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	io.WriteString(w, metrics.Load().(string))
}
