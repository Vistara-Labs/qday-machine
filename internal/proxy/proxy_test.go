package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
	"github.com/Vistara-Labs/qday-machine/internal/tunnel"
)

func TestGateAllowsPQKillsClassical(t *testing.T) {
	cases := []struct {
		name    string
		curve   tls.CurveID
		verdict string
	}{
		{"pq", tls.X25519MLKEM768, "allow"},
		{"x25519", tls.X25519, "kill"},
		{"p256", tls.CurveP256, "kill"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "gate.jsonl")
			server := tlsServer(t, tc.curve, tls.VersionTLS13)
			defer server.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := startProxy(t, ctx, logPath, server.Addr().String(), dir)
			defer p.Close()

			d := &net.Dialer{Timeout: 5 * time.Second}
			conn, err := tls.DialWithDialer(d, "tcp", p.ln.Addr().String(), &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "example.com",
				MinVersion:         tls.VersionTLS13,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tc.curve},
			})
			if tc.verdict == "allow" {
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			} else if err == nil {
				_ = conn.Close()
				t.Fatal("classical handshake was allowed through")
			}
			lines := waitLines(t, logPath, 1)
			if lines[0].Verdict != tc.verdict {
				t.Fatalf("%+v", lines[0])
			}
			if tc.verdict == "kill" && lines[0].Protocol != "tls" {
				t.Fatalf("%+v", lines[0])
			}
		})
	}
}

func TestObserveLetsClassicalFinish(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "gate.jsonl")
	server := tlsServer(t, tls.X25519, tls.VersionTLS13)
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := New(Config{
		Listen:    "127.0.0.1:0",
		LogPath:   logPath,
		Mark:      0,
		FixedDest: server.Addr().String(),
		Observe:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(ctx) }()
	t.Cleanup(func() { _ = p.Close() })
	waitListen(t, p)
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", p.ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "example.com",
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	lines := waitLines(t, logPath, 1)
	if lines[0].Verdict != "classical" {
		t.Fatalf("%+v", lines[0])
	}
}

func TestGateKillsTLS12(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "gate.jsonl")
	server := tlsServer(t, tls.X25519, tls.VersionTLS12)
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := startProxy(t, ctx, logPath, server.Addr().String(), dir)
	defer p.Close()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", p.ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "example.com",
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("tls 1.2 was allowed")
	}
	lines := waitLines(t, logPath, 1)
	if lines[0].Verdict != "kill" || lines[0].Group != "TLS1.2" {
		t.Fatalf("%+v", lines[0])
	}
}

func TestSSHVerdict(t *testing.T) {
	for _, pq := range []bool{true, false} {
		name := "classical"
		algs := []string{"curve25519-sha256", "ecdh-sha2-nistp256"}
		if pq {
			name = "pq"
			algs = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			logPath := filepath.Join(dir, "gate.jsonl")
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			got := make(chan struct{})
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-qday-test\r\n"))
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				if _, err := c.Write(sshkex.BuildKEXINIT(algs)); err != nil {
					return
				}
				buf := make([]byte, 2048)
				_, _ = br.Read(buf)
				if pq {
					_, _ = c.Write([]byte{0x42})
				}
				close(got)
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := startProxy(t, ctx, logPath, ln.Addr().String(), dir)
			defer p.Close()
			c, err := net.Dial("tcp", p.ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(8 * time.Second))
			if _, err := c.Write([]byte("SSH-2.0-qday-client\r\n")); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c)
			if _, err := br.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(sshkex.BuildKEXINIT(algs)); err != nil {
				t.Fatal(err)
			}
			hdr := make([]byte, 4)
			if _, err := io.ReadFull(br, hdr); err != nil {
				if pq {
					t.Fatal(err)
				}
			} else if pq {
				pktLen := binary.BigEndian.Uint32(hdr)
				if _, err := io.ReadFull(br, make([]byte, pktLen)); err != nil {
					t.Fatal(err)
				}
				marker := []byte{0}
				if _, err := io.ReadFull(br, marker); err != nil || marker[0] != 0x42 {
					t.Fatalf("relay marker %v %v", marker, err)
				}
			}
			lines := waitLines(t, logPath, 1)
			if pq {
				if lines[0].Verdict != "allow" || lines[0].Group != "mlkem768x25519-sha256" {
					t.Fatalf("%+v", lines[0])
				}
			} else if lines[0].Verdict != "kill" {
				t.Fatalf("%+v", lines[0])
			}
			select {
			case <-got:
			case <-time.After(3 * time.Second):
			}
		})
	}
}

func TestTunnelLabelsLastHop(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "gate.jsonl")
	if err := os.WriteFile(filepath.Join(dir, "tunnel-snis"), []byte("pq.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cert, pool, err := tunnel.EnsureCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	server := tlsServerNamed(t, tls.X25519, tls.VersionTLS13, "pq.example")
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := New(Config{
		Listen:        "127.0.0.1:0",
		LogPath:       logPath,
		Mark:          0,
		FixedDest:     server.Addr().String(),
		TunnelAddr:    "127.0.0.1:0",
		ExitListen:    "",
		TunnelSNIPath: filepath.Join(dir, "tunnel-snis"),
		Roots:         pool,
		Cert:          cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Listen on an ephemeral port for the exit, then point the gate at it.
	exitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitAddr := exitLn.Addr().String()
	_ = exitLn.Close()
	p.cfg.TunnelAddr = exitAddr
	p.cfg.ExitListen = exitAddr
	go func() { _ = p.Serve(ctx) }()
	t.Cleanup(func() { _ = p.Close() })
	waitListen(t, p)

	raw, err := net.DialTimeout("tcp", p.ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "pq.example",
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	if err := conn.Handshake(); err != nil {
		lines, _ := logline.ReadAll(logPath)
		t.Fatalf("handshake: %v\nlog: %+v", err, lines)
	}
	_ = conn.Close()
	lines := waitLines(t, logPath, 2)
	var sawTunnel, sawLabel bool
	for _, l := range lines {
		if l.Verdict == "tunnel" && l.Group == "X25519MLKEM768" {
			sawTunnel = true
		}
		if l.Verdict == "labeled-classical" && l.Protocol == "tunnel-last-hop" {
			sawLabel = true
		}
	}
	if !sawTunnel || !sawLabel {
		t.Fatalf("%+v", lines)
	}
}

func startProxy(t *testing.T, ctx context.Context, logPath, fixed, dir string) *Proxy {
	t.Helper()
	p, err := New(Config{
		Listen:    "127.0.0.1:0",
		LogPath:   logPath,
		Mark:      0,
		FixedDest: fixed,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(ctx) }()
	waitListen(t, p)
	return p
}

func waitListen(t *testing.T, p *Proxy) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.ln != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("proxy did not listen")
}

func waitLines(t *testing.T, path string, n int) []logline.Line {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lines, err := logline.ReadAll(path)
		if err == nil && len(lines) >= n {
			return lines
		}
		time.Sleep(20 * time.Millisecond)
	}
	lines, _ := logline.ReadAll(path)
	t.Fatalf("want %d lines, got %+v", n, lines)
	return nil
}

func tlsServer(t *testing.T, curve tls.CurveID, max uint16) net.Listener {
	return tlsServerNamed(t, curve, max, "example.com")
}

func tlsServerNamed(t *testing.T, curve tls.CurveID, max uint16, name string) net.Listener {
	t.Helper()
	min := uint16(tls.VersionTLS13)
	if max < min {
		min = max
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{leafCert(t, name)},
		MinVersion:       min,
		MaxVersion:       max,
		CurvePreferences: []tls.CurveID{curve},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln
}

func leafCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{name},
		Subject:      pkix.Name{CommonName: name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
