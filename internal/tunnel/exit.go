package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"github.com/Vistara-Labs/qday-machine/internal/sockmark"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
)

// ServeExit accepts PQ TLS connections from the gate and relays the raw
// bytes to the destination carried in the first line. It logs the
// destination's cleartext key-exchange group as a last hop. The exit dials
// with SO_MARK so nftables does not send that dial back into the gate.
func ServeExit(ctx context.Context, addr string, cert tls.Certificate, lg *logline.Logger, mark int) error {
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
		},
	})
	if err != nil {
		return err
	}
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
		go handleExit(c, lg, mark)
	}
}

func handleExit(c net.Conn, lg *logline.Logger, mark int) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	ip, port, ok := parseQDAY(line)
	if !ok {
		return
	}
	dest, err := dialMarked(ip, port, mark)
	if err != nil {
		_ = lg.Log(logline.Line{
			Dest:     net.JoinHostPort(ip.String(), strconv.Itoa(port)),
			Protocol: "tunnel-last-hop",
			Verdict:  "error",
			Reason:   "last hop dial: " + err.Error(),
		})
		return
	}
	defer dest.Close()
	_ = c.SetDeadline(time.Time{})
	_ = dest.SetDeadline(time.Time{})

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(dest, br)
		closeWrite(dest)
		close(done)
	}()

	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 8192)
	logged := false
	deadline := time.Now().Add(20 * time.Second)
	for {
		if !logged {
			_ = dest.SetReadDeadline(deadline)
		}
		n, rerr := dest.Read(tmp)
		if n > 0 {
			chunk := append([]byte(nil), tmp[:n]...)
			if !logged {
				buf = append(buf, chunk...)
				if logLastHop(lg, ip, port, buf) {
					logged = true
					_ = dest.SetReadDeadline(time.Time{})
				}
			}
			if _, werr := c.Write(chunk); werr != nil {
				return
			}
		}
		if rerr != nil {
			break
		}
	}
	<-done
}

func logLastHop(lg *logline.Logger, ip net.IP, port int, buf []byte) bool {
	if len(buf) < 5 {
		return false
	}
	dest := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	if buf[0] != 0x16 {
		if len(buf) < 8 {
			return false
		}
		_ = lg.Log(logline.Line{
			Dest:     dest,
			Protocol: "tunnel-last-hop",
			Group:    "unparseable",
			Verdict:  "labeled-classical",
			Reason:   "last hop classical, labeled",
		})
		return true
	}
	sh, _, need, err := tlshello.ParseServerFlight(buf)
	if need && err == nil {
		return false
	}
	if err != nil {
		_ = lg.Log(logline.Line{
			Dest:     dest,
			Protocol: "tunnel-last-hop",
			Group:    "unparseable",
			Verdict:  "labeled-classical",
			Reason:   "last hop classical, labeled",
		})
		return true
	}
	dec := tlshello.DecideTLS(sh)
	line := logline.Line{
		Dest:     dest,
		Protocol: "tunnel-last-hop",
		Group:    dec.Group,
		Verdict:  "labeled-classical",
		Reason:   "last hop classical, labeled",
	}
	if dec.HasGroup {
		line.GroupID = tlshello.GroupIDHex(dec.GroupID)
	}
	if dec.Verdict == "allow" {
		line.Verdict = "allow"
		line.Reason = "last hop negotiated a post-quantum group"
	}
	_ = lg.Log(line)
	return true
}

func parseQDAY(line string) (net.IP, int, bool) {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) != 3 || f[0] != "QDAY1" {
		return nil, 0, false
	}
	ip := net.ParseIP(f[1])
	port, err := strconv.Atoi(f[2])
	if ip == nil || err != nil || port < 1 || port > 65535 {
		return nil, 0, false
	}
	return ip, port, true
}

func dialMarked(ip net.IP, port, mark int) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 15 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			if mark == 0 {
				return nil
			}
			return c.Control(func(fd uintptr) {
				_ = sockmark.Set(fd, mark)
			})
		},
	}
	return d.Dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}
