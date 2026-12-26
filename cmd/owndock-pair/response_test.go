package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func BenchmarkInspectResponse(b *testing.B) {
	data := []byte(`{"Id":"test","Padding":"` + strings.Repeat("x", 12000) + `"}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var out struct{ ID string }
		if err := decodeResponse(bytes.NewReader(data), &out); err != nil || out.ID != "test" {
			b.Fatal(err)
		}
	}
}

func TestDecodeBoundaries(t *testing.T) {
	for len(scratch) > 0 {
		<-scratch
	}
	var out string
	if err := decodeResponse(strings.NewReader(`"private"`), &out); err != nil || out != "private" {
		t.Fatal(err)
	}
	if len(scratch) != 1 {
		t.Fatal("missing scratch")
	}
	buf := <-scratch
	if !bytes.Equal(buf[:cap(buf)], make([]byte, cap(buf))) {
		t.Fatal("retained response")
	}
	for i := 0; i < cap(scratch); i++ {
		scratch <- make([]byte, 0, 16<<10)
	}
	input := `"ok"` + strings.Repeat(" ", responseLimit-4)
	if err := decodeResponse(strings.NewReader(input), &out); err != nil || out != "ok" {
		t.Fatal(err)
	}
	for _, r := range []io.Reader{strings.NewReader(input + " "), strings.NewReader("true false"), iotest.ErrReader(io.ErrUnexpectedEOF)} {
		if err := decodeResponse(r, new(any)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
}
