// placement-relay shares only the replica's network namespace. SSH forwards
// the private socket without publishing the container port on the host.
package main

import (
	"io"
	"net"
	"os"
	"strconv"
	"time"
)

func main() {
	raw := os.Getenv("SERVICE_PORT")
	stdio := len(os.Args) == 3 && (os.Args[1] == "--stdio" || os.Args[1] == "--ready")
	if stdio {
		raw = os.Args[2]
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		os.Exit(2)
	}
	const socket = "/socket/http.sock"
	backend, addr := "tcp", "127.0.0.1:"+strconv.Itoa(port)
	if stdio {
		conn, err := net.DialTimeout(backend, addr, 3*time.Second)
		if err != nil {
			os.Exit(1)
		}
		defer conn.Close()
		if os.Args[1] == "--ready" {
			if _, err = os.Stdout.Write([]byte{1}); err != nil {
				return
			}
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		go func() { _, _ = io.Copy(conn, os.Stdin); _ = conn.(*net.TCPConn).CloseWrite() }()
		_, _ = io.Copy(os.Stdout, conn)
		return
	}
	var listener net.Listener
	if os.Getenv("HOST_RELAY") == "1" {
		listener, err = net.Listen("tcp", addr)
		backend, addr = "unix", socket
	} else {
		if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
			panic(err)
		}
		listener, err = net.Listen("unix", socket)
	}
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	slots := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				target, err := net.DialTimeout(backend, addr, 2*time.Second)
				if err != nil {
					return
				}
				defer target.Close()
				deadline := time.Now().Add(2 * time.Minute)
				_ = conn.SetDeadline(deadline)
				_ = target.SetDeadline(deadline)
				go func() { _, _ = io.Copy(target, conn); _ = target.(interface{ CloseWrite() error }).CloseWrite() }()
				_, _ = io.Copy(conn, target)
			}()
		default:
			conn.Close()
		}
	}
}
