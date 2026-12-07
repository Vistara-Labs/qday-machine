package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
)

type bufferedConn struct {
	net.Conn
	buf []byte
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) Peek(n int) ([]byte, error) {
	for len(b.buf) < n {
		tmp := make([]byte, n-len(b.buf))
		nn, err := b.Conn.Read(tmp)
		if nn > 0 {
			b.buf = append(b.buf, tmp[:nn]...)
		}
		if err != nil {
			return b.buf, err
		}
	}
	return b.buf[:n], nil
}

func (b *bufferedConn) PushFront(d []byte) {
	if len(d) == 0 {
		return
	}
	b.buf = append(append([]byte{}, d...), b.buf...)
}

type tapConn struct {
	net.Conn
	read []byte
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.read = append(t.read, p[:n]...)
	}
	return n, err
}

func readClientHello(bc *bufferedConn) ([]byte, string, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 8192)
	for {
		sni, consumed, need, err := tlshello.ParseClientHelloSNI(buf)
		if err != nil {
			return buf, sni, err
		}
		if !need {
			if consumed < len(buf) {
				bc.PushFront(buf[consumed:])
			}
			return append([]byte(nil), buf[:consumed]...), sni, nil
		}
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 1<<20 {
			return buf, "", fmt.Errorf("client hello too large")
		}
		if rerr != nil {
			return buf, "", rerr
		}
	}
}

func readServerHello(bc *bufferedConn) (tlshello.ServerHello, []byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 8192)
	for {
		sh, consumed, need, err := tlshello.ParseServerFlight(buf)
		if err != nil {
			return sh, buf, err
		}
		if !need {
			raw := append([]byte(nil), buf[:consumed]...)
			if consumed < len(buf) {
				bc.PushFront(buf[consumed:])
			}
			return sh, raw, nil
		}
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 1<<20 {
			return tlshello.ServerHello{}, buf, fmt.Errorf("server hello too large")
		}
		if rerr != nil {
			return tlshello.ServerHello{}, buf, rerr
		}
	}
}

func readIdent(bc *bufferedConn) (string, []byte, error) {
	buf := make([]byte, 0, 128)
	tmp := []byte{0}
	for {
		line, raw, need, err := sshkex.ParseIdent(buf)
		if err != nil {
			return "", nil, err
		}
		if !need {
			if len(raw) < len(buf) {
				bc.PushFront(buf[len(raw):])
			}
			return line, raw, nil
		}
		if _, err := io.ReadFull(bc, tmp); err != nil {
			return "", nil, err
		}
		buf = append(buf, tmp[0])
	}
}

func readPacket(bc *bufferedConn) ([]byte, []byte, error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	for {
		payload, raw, need, err := sshkex.ParsePacket(buf)
		if err != nil {
			return nil, nil, err
		}
		if !need {
			if len(raw) < len(buf) {
				bc.PushFront(buf[len(raw):])
			}
			return payload, raw, nil
		}
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 1<<20 {
			return nil, nil, fmt.Errorf("ssh packet too large")
		}
		if rerr != nil {
			return nil, nil, rerr
		}
	}
}

func readCONNECT(bc *bufferedConn) (*net.TCPAddr, error) {
	var buf []byte
	tmp := make([]byte, 1024)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 65536 {
			return nil, fmt.Errorf("proxy header too large")
		}
		if err != nil {
			return nil, err
		}
	}
	head, rest, _ := bytes.Cut(buf, []byte("\r\n\r\n"))
	line, _, _ := bytes.Cut(head, []byte("\r\n"))
	fs := strings.Fields(string(line))
	if len(fs) < 2 || !strings.EqualFold(fs[0], "CONNECT") {
		return nil, fmt.Errorf("not a CONNECT request")
	}
	hostport := fs[1]
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(hostport, "443")
	}
	// Answer in the client's version. BSD/macOS nc (`nc -X connect`, the usual
	// ssh ProxyCommand) sends HTTP/1.0 and rejects an HTTP/1.1 status line.
	version := "HTTP/1.1"
	if len(fs) >= 3 && fs[2] == "HTTP/1.0" {
		version = "HTTP/1.0"
	}
	if _, err := bc.Write([]byte(version + " 200 Connection Established\r\n\r\n")); err != nil {
		return nil, err
	}
	// Bytes the client sent after the header block belong to the tunnel.
	bc.PushFront(rest)
	return resolvePrefer4(hostport)
}

func resolvePrefer4(hostport string) (*net.TCPAddr, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.TCPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return &net.TCPAddr{IP: v4, Port: port}, nil
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return &net.TCPAddr{IP: ips[0], Port: port}, nil
}

func mustTunnelAddr(hostport string) *net.TCPAddr {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18444}
	}
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host)
	if ip == nil {
		ip = net.ParseIP("127.0.0.1")
	}
	return &net.TCPAddr{IP: ip, Port: port}
}

func splice(a, b *bufferedConn) {
	_ = a.SetDeadline(time.Time{})
	_ = b.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b.Conn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a.Conn)
	}()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func closeRST(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}
