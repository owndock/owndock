package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"
)

// A short-lived read-only entry for rolling upgrades. Never reconciles containers.
func runBridge() {
	for port, primary := range map[string]bool{"19583": false, "19584": true} {
		server := &http.Server{Addr: "127.0.0.1:" + port, Handler: handler(primary), ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 55 * time.Second}
		go func() { log.Fatal(server.ListenAndServe()) }()
	}
	for {
		updateBridge(root + "status.json")
		time.Sleep(time.Second)
	}
}

func updateBridge(path string) {
	b, err := os.ReadFile(path)
	var s state
	if err == nil && json.Unmarshal(b, &s) == nil && s.Updated <= time.Now().Unix() {
		legacy.snapshot.Store(&s)
	}
}
