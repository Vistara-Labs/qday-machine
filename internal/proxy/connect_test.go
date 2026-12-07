package proxy

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
)

func TestReadCONNECT(t *testing.T) {
	for _, tc := range []struct {
		name, req, wantStatus string
	}{
		// macOS / OpenBSD nc -X connect: HTTP/1.0, and it rejects a 1.1 reply.
		{"nc HTTP/1.0", "CONNECT 127.0.0.1:22 HTTP/1.0\r\n\r\nSSH-2.0-x\r\n", "HTTP/1.0 200 "},
		{"curl HTTP/1.1", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n\x16\x03\x01", "HTTP/1.1 200 "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl, sv := net.Pipe()
			defer cl.Close()
			defer sv.Close()
			go func() { _, _ = io.WriteString(cl, tc.req) }()
			reply := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(cl).ReadString('\n')
				reply <- line
			}()
			bc := &bufferedConn{Conn: sv}
			addr, err := readCONNECT(bc)
			if err != nil {
				t.Fatal(err)
			}
			if got := <-reply; !strings.HasPrefix(got, tc.wantStatus) {
				t.Fatalf("status %q, want prefix %q", got, tc.wantStatus)
			}
			_, wantRest, _ := strings.Cut(tc.req, "\r\n\r\n")
			if string(bc.buf) != wantRest {
				t.Fatalf("bytes after the header: %q, want %q", bc.buf, wantRest)
			}
			if addr.IP.String() != "127.0.0.1" {
				t.Fatalf("addr %v", addr)
			}
		})
	}
}
