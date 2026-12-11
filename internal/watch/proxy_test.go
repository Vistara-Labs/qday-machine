package watch

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
)

func TestProxyClassicalAndSecretSurvives(t *testing.T) {
	p := startProxy(t)
	ln := tlsServer(t, []tls.CurveID{tls.CurveP256}, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != "top-secret-value" {
			t.Errorf("server saw %q", b)
		}
		_, _ = io.WriteString(w, "ok-secret-reply")
	})
	body := doViaProxy(t, p, ln.Addr().String(), "api.example.test", []tls.CurveID{tls.CurveP256}, "top-secret-value")
	if body != "ok-secret-reply" {
		t.Fatalf("body %q", body)
	}
	hops := p.Hops()
	if len(hops) != 1 {
		t.Fatalf("hops %d", len(hops))
	}
	h := hops[0]
	if h.Verdict != VerdictClassical || h.Group != "secp256r1" || h.Version != "TLS1.3" {
		t.Fatalf("hop %+v", h)
	}
	if h.Host != "api.example.test" {
		t.Fatalf("host %q", h.Host)
	}
	text := Receipt{Command: "curl api.example.test", When: time.Unix(0, 0).UTC(), Hops: hops, Advice: adviceLines(hops)}.Format()
	if strings.Contains(text, "127.0.0.1") || strings.Contains(text, "top-secret") {
		t.Fatalf("receipt leaked:\n%s", text)
	}
	if !strings.Contains(text, "did not offer a post-quantum group") {
		t.Fatalf("advice missing:\n%s", text)
	}
}

func TestProxyServerChoosesClassical(t *testing.T) {
	p := startProxy(t)
	ln := tlsServer(t, []tls.CurveID{tls.X25519}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	doViaProxy(t, p, ln.Addr().String(), "api.stripe.com", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, "")
	hops := p.Hops()
	if len(hops) != 1 {
		t.Fatalf("hops %+v", hops)
	}
	if hops[0].Verdict != VerdictClassical || hops[0].Group != "X25519" || !hops[0].ClientOfferedPQ {
		t.Fatalf("hop %+v", hops[0])
	}
	line := adviceFor(hops[0])
	if !strings.Contains(line, "the server chose X25519") {
		t.Fatal(line)
	}
}

func TestProxyPostQuantum(t *testing.T) {
	p := startProxy(t)
	curves := []tls.CurveID{tls.X25519MLKEM768}
	ln := tlsServer(t, curves, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	doViaProxy(t, p, ln.Addr().String(), "api.example.test", curves, "")
	hops := p.Hops()
	if len(hops) != 1 {
		t.Fatalf("hops %+v", hops)
	}
	if hops[0].Verdict != VerdictPQ || hops[0].Group != "X25519MLKEM768" || hops[0].Version != "TLS1.3" {
		t.Fatalf("hop %+v", hops[0])
	}
	if hops[0].ClientOfferedPQ != true {
		t.Fatal("client offered PQ was not recorded")
	}
}

func TestProxySSHKex(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 256)
		_, _ = io.ReadAtLeast(c, buf[:1], 1)
		_, _ = c.Write([]byte("SSH-2.0-fake\r\n"))
		_, _ = c.Write(sshkex.BuildKEXINIT([]string{"mlkem768x25519-sha256", "curve25519-sha256"}))
		io.Copy(io.Discard, c)
	}()
	p := startProxy(t)
	p.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
	client, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "CONNECT github.com:22 HTTP/1.1\r\nHost: github.com:22\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	status := make([]byte, 64)
	if _, err := io.ReadAtLeast(client, status, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "SSH-2.0-client\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(sshkex.BuildKEXINIT([]string{"mlkem768x25519-sha256", "curve25519-sha256"})); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := io.ReadAtLeast(client, buf[:1], 1); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hops := p.Hops()
		if len(hops) > 0 {
			if hops[0].Group != "mlkem768x25519-sha256" || hops[0].Verdict != VerdictPQ {
				t.Fatalf("hop %+v", hops[0])
			}
			if hops[0].Host != "github.com" {
				t.Fatalf("host %q", hops[0].Host)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no ssh hop: %+v", p.Hops())
}

func TestStdioTunnelRelays(t *testing.T) {
	p := startProxy(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var out bytes.Buffer
	errc := make(chan error, 1)
	pr, pw := io.Pipe()
	go func() {
		errc <- stdioTunnel(p.Addr(), "127.0.0.1", port, pr, &out)
	}()
	if _, err := io.WriteString(pw, "hello-tunnel"); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stdio tunnel hung")
	}
	if !strings.Contains(out.String(), "hello-tunnel") {
		t.Fatalf("relayed %q", out.String())
	}
}

func startProxy(t *testing.T) *Proxy {
	t.Helper()
	p, err := Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func tlsServer(t *testing.T, curves []tls.CurveID, h http.HandlerFunc) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cert := testCert(t, "api.example.test")
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	srv := &http.Server{Handler: h}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(tlsLn) }()
	return ln
}

func doViaProxy(t *testing.T, p *Proxy, addr, sni string, curves []tls.CurveID, body string) string {
	t.Helper()
	proxyURL, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sni,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CurvePreferences:   curves,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/v1", rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = sni
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func testCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
