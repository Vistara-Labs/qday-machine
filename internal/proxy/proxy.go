package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/Vistara-Labs/qday-machine/internal/sockmark"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
	"github.com/Vistara-Labs/qday-machine/internal/tunnel"
)

// Config controls the egress gate.
type Config struct {
	Listen        string
	LogPath       string
	Mark          int
	TunnelAddr    string
	ExitListen    string
	TunnelSNIPath string
	FixedDest     string
	Roots         *x509.CertPool
	Cert          tls.Certificate
	// Observe logs classical handshakes and lets them finish.
	// The default for tests and for --enforce is to reset them.
	Observe bool
}

// Proxy accepts redirected (or explicit CONNECT) TCP connections, reads the
// cleartext key-exchange choice, and kills anything that is not post-quantum.
type Proxy struct {
	cfg Config
	log *logline.Logger
	ln  net.Listener
}

func New(cfg Config) (*Proxy, error) {
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:18443"
	}
	if cfg.Mark == 0 {
		cfg.Mark = 0x71
	}
	lg, err := logline.Open(cfg.LogPath)
	if err != nil {
		return nil, err
	}
	return &Proxy{cfg: cfg, log: lg}, nil
}

func (p *Proxy) Close() error {
	if p.ln != nil {
		_ = p.ln.Close()
	}
	return p.log.Close()
}

func (p *Proxy) Logger() *logline.Logger { return p.log }

// Serve accepts until ctx is cancelled. When ExitListen is set, the PQ
// tunnel exit runs in this process.
func (p *Proxy) Serve(ctx context.Context) error {
	if p.cfg.ExitListen != "" && len(p.cfg.Cert.Certificate) > 0 {
		go func() {
			_ = tunnel.ServeExit(ctx, p.cfg.ExitListen, p.cfg.Cert, p.log, p.cfg.Mark)
		}()
	}
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return err
	}
	p.ln = ln
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go p.handle(c)
	}
}

func (p *Proxy) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	bc := &bufferedConn{Conn: c}
	dest, err := p.destination(bc)
	if err != nil {
		p.emit(nil, "", "tcp", "", "", "kill", "unparseable; "+err.Error())
		closeRST(c)
		return
	}
	peek, err := bc.Peek(1)
	if err != nil {
		p.emit(dest, "", "tcp", "", "", "kill", "unparseable; no bytes")
		closeRST(c)
		return
	}
	switch peek[0] {
	case 0x16:
		p.serveTLS(bc, dest)
	case 'S':
		p.serveSSH(bc, dest)
	default:
		p.emit(dest, "", "tcp", "", "", "kill", "unparseable; not TLS or SSH")
		closeRST(c)
	}
}

func (p *Proxy) destination(bc *bufferedConn) (*net.TCPAddr, error) {
	if p.cfg.FixedDest != "" {
		return resolvePrefer4(p.cfg.FixedDest)
	}
	if addr, err := originalTCPDest(bc.Conn); err == nil {
		return addr, nil
	}
	return readCONNECT(bc)
}

func (p *Proxy) serveTLS(bc *bufferedConn, dest *net.TCPAddr) {
	rawCH, sni, err := readClientHello(bc)
	if err != nil {
		p.emit(dest, sni, "tls", "", "", "kill", "unparseable TLS; killed")
		closeRST(bc.Conn)
		return
	}
	if p.wantsTunnel(sni) {
		p.serveTunnel(bc, dest, sni, rawCH)
		return
	}
	up, err := p.dial(dest)
	if err != nil {
		p.emit(dest, sni, "tls", "", "", "error", "dial: "+err.Error())
		return
	}
	defer up.Close()
	if _, err := up.Write(rawCH); err != nil {
		p.emit(dest, sni, "tls", "", "", "error", "write client hello: "+err.Error())
		return
	}
	ub := &bufferedConn{Conn: up}
	sh, rawSH, err := readServerHello(ub)
	if err != nil {
		reason := "unparseable TLS; killed"
		if errors.Is(err, tlshello.ErrAlert) {
			reason = "TLS alert; killed"
		}
		verdict, reason, drop := p.observeOrDrop("kill", reason)
		p.emit(dest, sni, "tls", "", "", verdict, reason)
		if drop {
			closeRST(bc.Conn)
			closeRST(up)
			return
		}
		_, _ = bc.Write(rawSH)
		splice(bc, ub)
		return
	}
	dec := tlshello.DecideTLS(sh)
	gid := ""
	if dec.HasGroup {
		gid = tlshello.GroupIDHex(dec.GroupID)
	}
	verdict, reason, drop := p.observeOrDrop(dec.Verdict, dec.Reason)
	p.emit(dest, sni, dec.Protocol, dec.Group, gid, verdict, reason)
	if drop {
		closeRST(bc.Conn)
		closeRST(up)
		return
	}
	if _, err := bc.Write(rawSH); err != nil {
		return
	}
	splice(bc, ub)
}

func (p *Proxy) serveTunnel(bc *bufferedConn, dest *net.TCPAddr, sni string, rawCH []byte) {
	if p.cfg.TunnelAddr == "" || p.cfg.Roots == nil {
		p.emit(dest, sni, "tls", "", "", "error", "PQ tunnel is not configured")
		closeRST(bc.Conn)
		return
	}
	raw, err := p.dial(mustTunnelAddr(p.cfg.TunnelAddr))
	if err != nil {
		p.emit(dest, sni, "tunnel", "", "", "error", "tunnel dial: "+err.Error())
		return
	}
	tap := &tapConn{Conn: raw}
	cl := tls.Client(tap, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "qday-tunnel.local",
		RootCAs:            p.cfg.Roots,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		InsecureSkipVerify: false,
	})
	if err := cl.Handshake(); err != nil {
		p.emit(dest, sni, "tunnel", "", "", "error", "tunnel handshake: "+err.Error())
		_ = raw.Close()
		return
	}
	sh, _, need, perr := tlshello.ParseServerFlight(tap.read)
	dec := tlshello.DecideTLS(sh)
	if perr != nil || need || dec.Verdict != "allow" {
		group := dec.Group
		p.emit(dest, sni, "tunnel", group, "", "kill", "PQ tunnel hop did not negotiate a post-quantum group")
		closeRST(bc.Conn)
		_ = cl.Close()
		return
	}
	if _, err := fmt.Fprintf(cl, "QDAY1 %s %d\n", dest.IP.String(), dest.Port); err != nil {
		_ = cl.Close()
		return
	}
	if _, err := cl.Write(rawCH); err != nil {
		_ = cl.Close()
		return
	}
	p.emit(dest, sni, "tunnel", dec.Group, tlshello.GroupIDHex(dec.GroupID), "tunnel", "local PQ tunnel hop; last hop is logged separately")
	_ = bc.SetDeadline(time.Time{})
	_ = cl.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(cl, bc); _ = cl.Close() }()
	go func() { defer wg.Done(); _, _ = io.Copy(bc, cl) }()
	wg.Wait()
}

func (p *Proxy) serveSSH(bc *bufferedConn, dest *net.TCPAddr) {
	up, err := p.dial(dest)
	if err != nil {
		p.emit(dest, "", "ssh", "", "", "error", "dial: "+err.Error())
		return
	}
	defer up.Close()
	ub := &bufferedConn{Conn: up}
	_ = bc.SetDeadline(time.Now().Add(12 * time.Second))
	_ = up.SetDeadline(time.Now().Add(12 * time.Second))

	type idres struct {
		raw []byte
		err error
	}
	cch := make(chan idres, 1)
	sch := make(chan idres, 1)
	go func() {
		_, raw, err := readIdent(bc)
		cch <- idres{raw, err}
		if err == nil {
			_, _ = up.Write(raw)
		}
	}()
	go func() {
		_, raw, err := readIdent(ub)
		sch <- idres{raw, err}
		if err == nil {
			_, _ = bc.Write(raw)
		}
	}()
	ci := <-cch
	si := <-sch
	if ci.err != nil || si.err != nil {
		p.emit(dest, "", "ssh", "", "", "kill", "unparseable SSH; killed")
		closeRST(bc.Conn)
		closeRST(up)
		return
	}

	type pktres struct {
		payload []byte
		raw     []byte
		err     error
	}
	pc := make(chan pktres, 1)
	ps := make(chan pktres, 1)
	go func() {
		payload, raw, err := readPacket(bc)
		pc <- pktres{payload, raw, err}
	}()
	go func() {
		payload, raw, err := readPacket(ub)
		ps <- pktres{payload, raw, err}
	}()
	cp := <-pc
	sp := <-ps
	forwardedClient := false
	if sp.err != nil && cp.err == nil {
		if _, werr := up.Write(cp.raw); werr != nil {
			p.emit(dest, "", "ssh", "", "", "error", "write kexinit: "+werr.Error())
			return
		}
		forwardedClient = true
		_ = up.SetDeadline(time.Now().Add(8 * time.Second))
		payload, raw, err := readPacket(ub)
		sp = pktres{payload, raw, err}
	}
	if cp.err != nil || sp.err != nil {
		verdict, reason, drop := p.observeOrDrop("kill", "unparseable SSH; killed")
		p.emit(dest, "", "ssh", "", "", verdict, reason)
		if drop {
			closeRST(bc.Conn)
			closeRST(up)
			return
		}
	} else {
		ck, cerr := sshkex.ParseKEXINIT(cp.payload)
		sk, serr := sshkex.ParseKEXINIT(sp.payload)
		if cerr != nil || serr != nil {
			verdict, reason, drop := p.observeOrDrop("kill", "unparseable SSH; killed")
			p.emit(dest, "", "ssh", "", "", verdict, reason)
			if drop {
				closeRST(bc.Conn)
				closeRST(up)
				return
			}
		} else {
			alg, ok := sshkex.Negotiate(ck.KexAlgs, sk.KexAlgs)
			dec := sshkex.DecideKex(alg, ok)
			verdict, reason, drop := p.observeOrDrop(dec.Verdict, dec.Reason)
			p.emit(dest, "", dec.Protocol, dec.Group, "", verdict, reason)
			if drop {
				closeRST(bc.Conn)
				closeRST(up)
				return
			}
		}
	}
	if !forwardedClient {
		if _, err := up.Write(cp.raw); err != nil {
			return
		}
	}
	if _, err := bc.Write(sp.raw); err != nil {
		return
	}
	splice(bc, ub)
}

func (p *Proxy) dial(addr *net.TCPAddr) (net.Conn, error) {
	if addr == nil {
		return nil, errors.New("nil dest")
	}
	d := &net.Dialer{
		Timeout: 15 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			if p.cfg.Mark == 0 {
				return nil
			}
			return c.Control(func(fd uintptr) {
				_ = sockmark.Set(fd, p.cfg.Mark)
			})
		},
	}
	return d.Dial("tcp", addr.String())
}

func (p *Proxy) wantsTunnel(sni string) bool {
	if sni == "" || p.cfg.TunnelSNIPath == "" {
		return false
	}
	b, err := os.ReadFile(p.cfg.TunnelSNIPath)
	if err != nil {
		return false
	}
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == sni {
			return true
		}
	}
	return false
}

// observeOrDrop turns a kill into a log line when the gate is only watching.
func (p *Proxy) observeOrDrop(verdict, reason string) (string, string, bool) {
	if verdict == "allow" || verdict == "" {
		return verdict, reason, false
	}
	if p.cfg.Observe {
		return "classical", strings.TrimSuffix(reason, "; killed") + "; logged, not killed", false
	}
	return "kill", reason, true
}

func (p *Proxy) emit(dest *net.TCPAddr, sni, proto, group, groupID, verdict, reason string) {
	d := ""
	if dest != nil {
		d = dest.String()
	}
	_ = p.log.Log(logline.Line{
		Dest: d, SNI: sni, Protocol: proto, Group: group, GroupID: groupID,
		Verdict: verdict, Reason: reason,
	})
}
