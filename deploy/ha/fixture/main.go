// Isolated VM and named volume acceptance fixture.
package main

import (
	"fmt"
	"net/http"
	"os"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "write" {
		if err := os.WriteFile("/data/marker", []byte(os.Args[2]), 0600); err != nil {
			panic(err)
		}
		return
	}
	http.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		for _, p := range []string{"/proc/meminfo", "/proc/stat", "/proc/sys/kernel/random/boot_id"} {
			b, _ := os.ReadFile(p)
			fmt.Fprintln(w, string(b))
		}
		var fs syscall.Statfs_t
		syscall.Statfs("/data", &fs)
		fmt.Fprintf(w, "disk %d\n", fs.Bavail*uint64(fs.Bsize))
	})
	http.Handle("/", http.FileServer(http.Dir("/data")))
	panic((&http.Server{Addr: "127.0.0.1:8080", ReadHeaderTimeout: 3 * time.Second}).ListenAndServe())
}
