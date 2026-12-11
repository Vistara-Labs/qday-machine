package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
)

// Proxy is an HTTP CONNECT proxy on 127.0.0.1. It relays tunnel bytes
// unchanged and reads the cleartext TLS ClientHello / ServerHello (and SSH
// KEXINIT) as they pass. It does not terminate TLS and it has no private key.
type Proxy struct {
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc

	// Dial overrides the upstream dial. Tests point a hostname at a local socket.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	closed bool
	hops   []Hop
	wg     sync.WaitGroup
	connWG sync.WaitGroup
}

// Listen starts a proxy on 127.0.0.1:<ephemeral>.
func Listen(ctx context.Context) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &Proxy{ln: ln, ctx: ctx, cancel: cancel}
	p.wg.Add(1)
	go p.accept()
	return p, nil
}

// Addr is host:port, suitable for HTTPS_PROXY.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// URL is the http:// proxy URL for the child environment.
func (p *Proxy) URL() string { return "http://" + p.Addr() }

// Port is the local listen port.
func (p *Proxy) Port() int { return p.ln.Addr().(*net.TCPAddr).Port }

// Hops returns a copy of the handshakes seen so far.
func (p *Proxy) Hops() []Hop {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Hop, len(p.hops))
	copy(out, p.hops)
	return out
}

func (p *Proxy) add(h Hop) {
	if h.Count == 0 {
		h.Count = 1
	}
	p.mu.Lock()
	p.hops = append(p.hops, h)
	p.mu.Unlock()
}

// Close stops the listener and in-flight tunnels.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.cancel()
	_ = p.ln.Close()
	p.wg.Wait()
}

// WaitIdle waits until current tunnels finish, or for d.
func (p *Proxy) WaitIdle(d time.Duration) {
	done := make(chan struct{})
	go func() {
		p.connWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
	}
}

func (p *Proxy) accept() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = c.Close()
			return
		}
		p.connWG.Add(1)
		p.wg.Add(1)
		p.mu.Unlock()
		go func() {
			defer p.wg.Done()
			defer p.connWG.Done()
			p.serve(c)
		}()
	}
}

func (p *Proxy) serve(c net.Conn) {
	defer c.Close()
	select {
	case <-p.ctx.Done():
		return
	default:
	}
	bc := &bufferedConn{Conn: c}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	host, port, err := readCONNECT(bc)
	if err != nil {
		return
	}
	peek, err := bc.Peek(1)
	if err != nil {
		p.add(unseen(host, port, "tcp", "no bytes after CONNECT"))
		return
	}
	switch peek[0] {
	case 0x16:
		p.serveTLS(bc, host, port)
	case 'S':
		p.serveSSH(bc, host, port)
	default:
		p.add(unseen(host, port, "tcp", "not a TLS or SSH handshake"))
		p.relay(bc, host, port)
	}
}

func (p *Proxy) relay(bc *bufferedConn, host string, port int) {
	up, err := p.dial(host, port)
	if err != nil {
		return
	}
	defer up.Close()
	_ = bc.SetDeadline(time.Time{})
	splice(p.ctx, bc, &bufferedConn{Conn: up})
}

func (p *Proxy) dial(host string, port int) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(p.ctx, 20*time.Second)
	defer cancel()
	if p.Dial != nil {
		return p.Dial(ctx, "tcp", addr)
	}
	d := &net.Dialer{Timeout: 20 * time.Second}
	return d.DialContext(ctx, "tcp", addr)
}

func (p *Proxy) serveTLS(bc *bufferedConn, host string, port int) {
	ch, rawCH, err := readClientHello(bc)
	if err != nil && len(rawCH) == 0 {
		p.add(unseen(host, port, "tls", "ClientHello did not parse"))
		return
	}
	up, err := p.dial(host, port)
	if err != nil {
		p.add(unseen(host, port, "tls", "connection failed"))
		return
	}
	defer up.Close()
	if len(rawCH) > 0 {
		if _, werr := up.Write(rawCH); werr != nil {
			p.add(unseen(host, port, "tls", "connection failed"))
			return
		}
	}
	ub := &bufferedConn{Conn: up}
	sh, rawSH, g12, has12, serr := readServerFlight(ub)
	if len(rawSH) > 0 {
		_, _ = bc.Write(rawSH)
	}
	if serr != nil && !sh.HasGroup && sh.LegacyVersion == 0 {
		h := unseen(host, port, "tls", "ServerHello did not parse")
		h.Host = nameHost(ch.SNI, host)
		p.add(h)
	} else {
		p.add(classifyTLS(sh, g12, has12, ch, ch.SNI, host, port))
	}
	_ = bc.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	splice(p.ctx, bc, ub)
}

func readCONNECT(bc *bufferedConn) (host string, port int, err error) {
	var buf []byte
	tmp := make([]byte, 1024)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 65536 {
			return "", 0, errors.New("proxy header too large")
		}
		if rerr != nil {
			return "", 0, rerr
		}
	}
	head, rest, _ := bytes.Cut(buf, []byte("\r\n\r\n"))
	line, _, _ := bytes.Cut(head, []byte("\r\n"))
	fs := strings.Fields(string(line))
	if len(fs) < 2 || !strings.EqualFold(fs[0], "CONNECT") {
		return "", 0, errors.New("not a CONNECT request")
	}
	host, port, err = splitAuthority(fs[1])
	if err != nil {
		return "", 0, err
	}
	// Answer in the client's HTTP version. macOS nc sends HTTP/1.0 and
	// rejects an HTTP/1.1 status line.
	version := "HTTP/1.1"
	if len(fs) >= 3 && fs[2] == "HTTP/1.0" {
		version = "HTTP/1.0"
	}
	if _, err := bc.Write([]byte(version + " 200 Connection Established\r\n\r\n")); err != nil {
		return "", 0, err
	}
	bc.PushFront(rest)
	return host, port, nil
}

func splitAuthority(hp string) (string, int, error) {
	if !strings.Contains(hp, ":") {
		return hp, 443, nil
	}
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, fmt.Errorf("CONNECT authority: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("CONNECT port %q", portStr)
	}
	return host, port, nil
}

func readClientHello(bc *bufferedConn) (tlshello.ClientHello, []byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 16384)
	_ = bc.SetDeadline(time.Now().Add(10 * time.Second))
	defer bc.SetDeadline(time.Time{})
	for {
		ch, consumed, need, err := tlshello.ParseClientHello(buf)
		if err != nil {
			return ch, append([]byte(nil), buf...), err
		}
		if !need {
			if consumed < len(buf) {
				bc.PushFront(buf[consumed:])
			}
			return ch, append([]byte(nil), buf[:consumed]...), nil
		}
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 1<<20 {
			return tlshello.ClientHello{}, buf, errors.New("client hello too large")
		}
		if rerr != nil {
			return tlshello.ClientHello{}, buf, rerr
		}
	}
}

// readServerFlight reads the cleartext server flight. For TLS 1.3 that is the
// ServerHello. For TLS 1.2 it continues through ServerKeyExchange when the
// named curve is still in the clear. raw is every byte read, which the caller
// must relay.
func readServerFlight(bc *bufferedConn) (sh tlshello.ServerHello, raw []byte, g12 uint16, has12 bool, err error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 16384)
	_ = bc.SetDeadline(time.Now().Add(10 * time.Second))
	defer bc.SetDeadline(time.Time{})
	var haveSH bool
	for {
		if !haveSH {
			s, _, need, perr := tlshello.ParseServerFlight(buf)
			if perr != nil {
				return s, append([]byte(nil), buf...), 0, false, perr
			}
			if !need {
				sh = s
				haveSH = true
				ver := sh.SupportedVersion
				if ver == 0 {
					ver = sh.LegacyVersion
				}
				if ver >= 0x0304 {
					return sh, append([]byte(nil), buf...), 0, false, nil
				}
			}
		}
		if haveSH {
			g, found, need, serr := tlshello.ScanTLS12NamedGroup(buf)
			if serr != nil && !errors.Is(serr, tlshello.ErrAlert) {
				return sh, append([]byte(nil), buf...), 0, false, nil
			}
			if found {
				return sh, append([]byte(nil), buf...), g, true, nil
			}
			if !need {
				return sh, append([]byte(nil), buf...), 0, false, nil
			}
		}
		n, rerr := bc.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if len(buf) > 1<<16 {
			return sh, append([]byte(nil), buf...), g12, has12, nil
		}
		if rerr != nil {
			if haveSH {
				return sh, append([]byte(nil), buf...), 0, false, nil
			}
			return tlshello.ServerHello{}, append([]byte(nil), buf...), 0, false, rerr
		}
	}
}

func splice(ctx context.Context, a, b *bufferedConn) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()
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
	close(done)
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}
