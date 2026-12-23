package main

import (
	"net"
	"os"
	"syscall"
)

func socketPair() (net.Conn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, err
	}
	left := os.NewFile(uintptr(fds[0]), "relay")
	defer left.Close()
	right := os.NewFile(uintptr(fds[1]), "stream")
	c, err := net.FileConn(left)
	if err != nil {
		right.Close()
	}
	return c, right, err
}
