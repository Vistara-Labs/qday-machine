package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
)

// Target is one endpoint to handshake with.
type Target struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"` // "tls" or "ssh"
	Sources  []string `json:"sources,omitempty"`
}

func (t Target) addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// Label is host, or host:port when the port is not the protocol default, with
// an ssh:// prefix for SSH.
func (t Target) Label() string {
	s := t.Host
	if (t.Protocol == "tls" && t.Port != 443) || (t.Protocol == "ssh" && t.Port != 22) {
		s = t.addr()
	}
	if t.Protocol == "ssh" {
		s = "ssh://" + s
	}
	return s
}

// Result is one handshake. No application data is sent: TLS stops after the
// handshake, SSH after reading the server's KEXINIT.
type Result struct {
	Target
	Version string `json:"version,omitempty"`
	Group   string `json:"group,omitempty"`
	PQ      bool   `json:"pq"`
	Failed  bool   `json:"unreachable"`
	Detail  string `json:"detail"`
}

// ParseTarget accepts host, host:port, https://host[:port][/path],
// ssh://[user@]host[:port], and git@host:owner/repo.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	t := Target{Protocol: "tls", Port: 443}
	switch {
	case strings.HasPrefix(s, "ssh://"):
		t.Protocol, t.Port = "ssh", 22
		s = strings.TrimPrefix(s, "ssh://")
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndexByte(s, '@'); i >= 0 {
			s = s[i+1:]
		}
	case strings.HasPrefix(s, "https://"):
		s = strings.TrimPrefix(s, "https://")
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndexByte(s, '@'); i >= 0 {
			s = s[i+1:]
		}
	case strings.Contains(s, "://"):
		return Target{}, fmt.Errorf("%s: only https:// and ssh:// are supported", s)
	case isSCPRemote(s):
		// scp-like git remote: git@github.com:owner/repo.git
		rest := s[strings.LastIndexByte(s, '@')+1:]
		host, _, _ := strings.Cut(rest, ":")
		return Target{Host: strings.ToLower(host), Port: 22, Protocol: "ssh"}, nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, fmt.Errorf("%s: bad port", s)
		}
		s, t.Port = h, n
	}
	if s == "" || strings.ContainsAny(s, " /\\") {
		return Target{}, fmt.Errorf("%q is not a host", s)
	}
	t.Host = strings.ToLower(strings.TrimSuffix(s, "."))
	return t, nil
}

// TLSTargets turns hostnames into port-443 TLS targets.
func TLSTargets(hosts []string) []Target {
	out := make([]Target, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, Target{Host: h, Port: 443, Protocol: "tls"})
	}
	return out
}

// Probe handshakes with each target and stops. Concurrency is clamped to MaxConcurrency.
func Probe(ctx context.Context, targets []Target, concurrency int) []Result {
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > MaxConcurrency {
		concurrency = MaxConcurrency
	}
	out := make([]Result, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			if t.Protocol == "ssh" {
				out[i] = probeSSH(ctx, t)
			} else {
				out[i] = probeTLS(ctx, t)
			}
		}(i, t)
	}
	wg.Wait()
	return out
}

func probeTLS(ctx context.Context, t Target) Result {
	res := Result{Target: t}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		// Go's default curve preferences offer X25519MLKEM768 first, so the
		// group recorded is the server's choice when PQ is on the table.
		Config: &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12},
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c, err := d.DialContext(dctx, "tcp", t.addr())
	if err != nil {
		res.Failed = true
		res.Detail = "unreachable"
		return res
	}
	st := c.(*tls.Conn).ConnectionState()
	_ = c.Close()
	res.Group = st.CurveID.String()
	if st.Version < tls.VersionTLS13 {
		res.Version = "TLS1.2"
		res.Detail = "TLS 1.2 or earlier"
		return res
	}
	res.Version = "TLS1.3"
	res.PQ = tlshello.IsPQ(uint16(st.CurveID))
	if res.PQ {
		res.Detail = "post-quantum end to end"
	} else {
		res.Detail = "classical key exchange"
	}
	return res
}

// probeSSH sends an identification string, reads the server's identification
// and KEXINIT, and closes. It never sends a KEXINIT, so no key exchange or
// authentication starts. The server is post-quantum ready when its list
// contains ML-KEM or sntrup; any current OpenSSH client then negotiates it.
func probeSSH(ctx context.Context, t Target) Result {
	res := Result{Target: t, Version: "SSH"}
	d := &net.Dialer{Timeout: 8 * time.Second}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c, err := d.DialContext(dctx, "tcp", t.addr())
	if err != nil {
		res.Failed, res.Detail = true, "unreachable"
		return res
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("SSH-2.0-qday-scan\r\n")); err != nil {
		res.Failed, res.Detail = true, "unreachable"
		return res
	}
	var buf []byte
	tmp := make([]byte, 4096)
	identDone := false
	for {
		n, rerr := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if !identDone {
			_, raw, need, err := sshkex.ParseIdent(buf)
			if err != nil {
				res.Failed, res.Detail = true, "not an SSH server"
				return res
			}
			if !need {
				buf = buf[len(raw):]
				identDone = true
			}
		}
		if identDone {
			payload, _, need, err := sshkex.ParsePacket(buf)
			if err != nil {
				res.Failed, res.Detail = true, "unparseable SSH"
				return res
			}
			if !need {
				k, err := sshkex.ParseKEXINIT(payload)
				if err != nil {
					res.Failed, res.Detail = true, "unparseable SSH"
					return res
				}
				for _, alg := range k.KexAlgs {
					if sshkex.PQKex[alg] {
						res.PQ, res.Group = true, alg
						res.Detail = "post-quantum offered"
						return res
					}
				}
				if len(k.KexAlgs) > 0 {
					res.Group = k.KexAlgs[0]
				}
				res.Detail = "no post-quantum key exchange offered"
				return res
			}
		}
		if rerr != nil {
			res.Failed, res.Detail = true, "unreachable"
			return res
		}
	}
}

// isSCPRemote reports user@host:path, where path is not a port number.
func isSCPRemote(s string) bool {
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return false
	}
	_, path, ok := strings.Cut(s[at+1:], ":")
	if !ok || path == "" {
		return false
	}
	_, err := strconv.Atoi(path)
	return err != nil
}
