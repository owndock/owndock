package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The stream has its own connection. Only filtered IDs survive a poll.
// Never cache inspect output (environment, mounts, health or IP addresses).
type engine struct {
	client     *http.Client
	mu         sync.Mutex
	generation uint64
	lists      map[string]idList
}
type idList struct {
	ids   string
	until time.Time
}

var localEngine *engine
var containerID = regexp.MustCompile("^[0-9a-f]{64}$")

const engineURL = "http://docker/v1.45/"

func initEngine() {
	if os.Getenv("OWNDOCK_PAIR_CLI") == "1" || os.Getenv("DOCKER_HOST") != "" || os.Getenv("DOCKER_CONTEXT") != "" {
		return
	}
	localEngine = newEngine("/var/run/docker.sock")
	go localEngine.watch(context.Background())
}
func newEngine(socket string) *engine {
	transport := &http.Transport{MaxIdleConnsPerHost: 3, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
	return &engine{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (e *engine) open(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, engineURL+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("Docker API status %d", resp.StatusCode)
	}
	return resp.Body, nil
}
func (e *engine) get(path string, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	select {
	case dockerSlots <- struct{}{}:
		defer func() { <-dockerSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	body, err := e.open(ctx, path)
	if err != nil {
		return err
	}
	defer body.Close()
	return decodeResponse(body, out)
}

// Reuse a bounded scratch area per Docker slot. Clear all received bytes
// (including partial reads) before making the storage available again.
const responseLimit = 2 << 20

var scratch = make(chan []byte, cap(dockerSlots))

func decodeResponse(body io.Reader, out any) error {
	var data []byte
	select {
	case data = <-scratch:
	default:
		data = make([]byte, 0, 16<<10)
	}
	defer func() {
		clear(data)
		if cap(data) <= 64<<10 {
			select {
			case scratch <- data[:0]:
			default:
			}
		}
	}()
	for {
		if len(data) == cap(data) {
			next := make([]byte, len(data), min(2*cap(data), responseLimit+1))
			copy(next, data)
			clear(data)
			data = next
		}
		n, err := body.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if len(data) > responseLimit {
			return errors.New("Docker response exceeds limit")
		}
		if err == io.EOF {
			return json.Unmarshal(data, out)
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
}
func (e *engine) reset(connected bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.generation++
	e.lists = nil
	if connected {
		e.lists = make(map[string]idList)
	}
}
func (e *engine) watch(ctx context.Context) {
	for ctx.Err() == nil {
		stream, cancel := context.WithTimeout(ctx, 5*time.Minute)
		e.events(stream)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}
func (e *engine) events(ctx context.Context) {
	body, err := e.open(ctx, "events?filters="+url.QueryEscape(`{"type":["container","network","image"]}`))
	if err != nil {
		return
	}
	defer body.Close()
	e.reset(true)
	defer e.reset(false)
	dec := json.NewDecoder(io.LimitReader(body, 2<<20))
	for dec.Decode(&struct{}{}) == nil {
		e.reset(true)
	}
}
func runningIDs(labels []string) (string, error) {
	if localEngine == nil {
		args := []string{"ps", "-q", "--no-trunc"}
		for _, l := range labels {
			args = append(args, "--filter", "label="+l)
		}
		return docker(args...)
	}
	return localEngine.running(labels)
}
func (e *engine) running(labels []string) (string, error) {
	// Docker labels cannot contain NUL. Defer wire encoding until a cache miss.
	for _, label := range labels {
		if label == "" || strings.IndexByte(label, 0) >= 0 {
			return "", errors.New("invalid container label")
		}
	}
	key := strings.Join(labels, "\x00")
	if labels == nil {
		key = "\x00"
	}
	e.mu.Lock()
	hit, gen := e.lists[key], e.generation
	e.mu.Unlock()
	if time.Now().Before(hit.until) {
		return hit.ids, nil
	}
	var rows []struct{ ID string }
	filters, _ := json.Marshal(map[string][]string{"label": labels})
	if err := e.get("containers/json?filters="+url.QueryEscape(string(filters)), &rows); err != nil {
		return "", err
	}
	if rows == nil {
		return "", errors.New("missing container list")
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		if !containerID.MatchString(row.ID) {
			return "", errors.New("invalid container ID")
		}
		ids[i] = row.ID
	}
	result := strings.Join(ids, "\n")
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen == e.generation && e.lists != nil && len(ids) <= 256 {
		// At capacity, expired entries must not disable caching until the next event.
		if len(e.lists) >= 64 {
			now := time.Now()
			for filter, entry := range e.lists {
				if !now.Before(entry.until) {
					delete(e.lists, filter)
				}
			}
			if len(e.lists) >= 64 {
				return result, nil
			}
		}
		e.lists[key] = idList{result, time.Now().Add(15 * time.Second)}
	}
	return result, nil
}
func imageConfig(image string) (string, error) {
	if localEngine == nil {
		return docker("image", "inspect", "--format", "{{json .Config}}", image)
	}
	var row struct {
		ID     string
		Config json.RawMessage
	}
	if !digest.MatchString(image) {
		return "", errors.New("invalid image digest")
	}
	if err := localEngine.get("images/"+image+"/json", &row); err != nil {
		return "", err
	}
	if row.ID != image || len(row.Config) == 0 || row.Config[0] != '{' {
		return "", errors.New("missing image defaults")
	}
	return string(row.Config), nil
}

// Spare lookups precede mutations and must always bypass the cache.
func spareID(name string) (string, error) {
	filter := "^/" + name + "$"
	if localEngine == nil {
		return docker("ps", "-aq", "--no-trunc", "--filter", "name="+filter)
	}
	filters, _ := json.Marshal(map[string][]string{"name": {filter}})
	var rows []struct {
		ID    string
		Names []string
	}
	if err := localEngine.get("containers/json?all=1&filters="+url.QueryEscape(string(filters)), &rows); err != nil {
		return "", err
	}
	if rows != nil && len(rows) == 0 {
		return "", nil
	}
	if len(rows) != 1 || !containerID.MatchString(rows[0].ID) || len(rows[0].Names) == 0 || rows[0].Names[0] != "/"+name {
		return "", errors.New("ambiguous spare")
	}
	return rows[0].ID, nil
}
