// Private companion listeners. A request never leaves its configured route.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"time"
)

type rule struct {
	Key     string
	Listen  int
	Enabled bool
}

var valid = regexp.MustCompile("^[a-f0-9]{32}$")

func loop(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
func (r rule) ports() [2]string {
	if r.Listen >= 21000 {
		return [2]string{loop(20992), loop(20993)}
	}
	return [2]string{loop(r.Listen + 1), loop(r.Listen + 2)}
}

var transport = &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 15 * time.Second, MaxConnsPerHost: 24}

func ready(ctx context.Context, addr, key string) bool {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, "GET", "http://"+addr+"/"+key+"/.owndock-ready", nil)
	if err != nil {
		return false
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 204
}
func forward(w http.ResponseWriter, r *http.Request, key string, ports [2]string) {
	if r.Method == "CONNECT" || r.URL.Path == "/"+key+"/.owndock-ready" {
		http.NotFound(w, r)
		return
	}
	safe := (r.Method == "GET" || r.Method == "HEAD") && r.ContentLength == 0 && r.Header.Get("Upgrade") == ""
	for i, addr := range ports {
		if !ready(r.Context(), addr, key) {
			continue
		}
		if r.URL.Path == "/.owndock-ready" {
			w.WriteHeader(204)
			return
		}
		target := &url.URL{Scheme: "http", Host: addr}
		failed := false
		proxy := httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-OwnDock-Route", key)
			pr.SetXForwarded()
		}, ErrorHandler: func(http.ResponseWriter, *http.Request, error) { failed = true }}
		w.Header().Set("X-OwnDock-Ingress", []string{"local", "peer"}[i])
		proxy.ServeHTTP(w, r)
		if !failed {
			return
		}
		if !safe {
			break
		}
	}
	w.Header().Del("X-OwnDock-Ingress")
	http.Error(w, "no available upstream", 503)
}
func rules(path string) map[int]rule {
	var cfg map[string]rule
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	out := map[int]rule{}
	for k, v := range cfg {
		p := v.Listen
		if !v.Enabled {
			continue
		}
		if !valid.MatchString(k) || v.Key != k || !(p >= 21000 && p <= 21063 || p >= 20800 && p <= 20809 && (p-20800)%3 == 0) || out[p].Enabled {
			return nil
		}
		out[p] = v
	}
	return out
}
func main() {
	if len(os.Args) != 2 {
		log.Fatal("rules file required")
	}
	path := os.Args[1]
	active := map[int]net.Listener{}
	for {
		reconcile(path, active)
		time.Sleep(5 * time.Second)
	}
}

func reconcile(path string, active map[int]net.Listener) {
	entries := rules(path)
	for p, ln := range active {
		if !entries[p].Enabled {
			ln.Close()
			delete(active, p)
		}
	}
	for p := range entries {
		if active[p] != nil {
			continue
		}
		ln, e := net.Listen("tcp4", loop(p+1000))
		if e != nil {
			log.Print(e)
			continue
		}
		active[p] = ln
		srv := http.Server{ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 20 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v := rules(path)[p]
			if !v.Enabled {
				http.Error(w, "disabled", 503)
				return
			}
			forward(w, req, v.Key, v.ports())
		})}
		go srv.Serve(ln)
	}

}
