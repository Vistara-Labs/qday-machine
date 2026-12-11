package watch

import (
	"bytes"
	"context"
	"image/png"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRunTrueReportsBlindSpot(t *testing.T) {
	dir := t.TempDir()
	pngPath := filepath.Join(dir, "card.png")
	var out, errb bytes.Buffer
	res, err := Run(context.Background(), Options{
		Command: []string{"true"},
		Stdout:  &out,
		Stderr:  &errb,
		PNG:     pngPath,
		Env:     os.Environ(),
		Now:     time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatal(res.ExitCode)
	}
	text := out.String()
	if !strings.Contains(text, "This tool may ignore HTTPS_PROXY") {
		t.Fatalf("blind spot missing:\n%s", text)
	}
	if !strings.Contains(text, "No curve is publicly broken.") {
		t.Fatal(text)
	}
	img, err := os.ReadFile(pngPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(img)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "card.png") {
		t.Fatalf("stderr %q", errb.String())
	}
}

func TestRunExitCode(t *testing.T) {
	res, err := Run(context.Background(), Options{
		Command: []string{"sh", "-c", "exit 7"},
		Stdout:  &bytes.Buffer{},
		Stderr:  &bytes.Buffer{},
		PNG:     "-",
		Env:     os.Environ(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit %d", res.ExitCode)
	}
}

func TestBypassDetection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("bypass integration is asserted on linux")
	}
	ip := localIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 8)
		_, _ = c.Read(buf)
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var out bytes.Buffer
	// Hold the socket long enough for /proc to be sampled.
	script := "import socket,time,sys\n" +
		"s=socket.create_connection((sys.argv[1], int(sys.argv[2])))\n" +
		"time.sleep(0.6)\n" +
		"s.close()\n"
	res, err := Run(context.Background(), Options{
		Command: []string{"python3", "-c", script, ip.String(), port},
		Stdout:  &out,
		Stderr:  &bytes.Buffer{},
		PNG:     "-",
		Env:     os.Environ(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatal(res.ExitCode)
	}
	if res.BypassTCP < 1 {
		t.Fatalf("expected a bypassed connection, tcp=%d quic=%d\n%s", res.BypassTCP, res.BypassQUIC, out.String())
	}
	if strings.Contains(out.String(), ip.String()) {
		t.Fatalf("receipt printed the address:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "may ignore HTTPS_PROXY") {
		t.Fatal(out.String())
	}
	_ = strconv.Itoa(0)
}

func localIPv4(t *testing.T) net.IP {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
				continue
			}
			return ipn.IP.To4()
		}
	}
	t.Skip("no non-loopback ipv4")
	return nil
}
