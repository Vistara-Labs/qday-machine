package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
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
	// SSH only: whether the server lists ML-KEM or sntrup at all.
	ServerOffersPQ bool `json:"server_offers_pq,omitempty"`
}

// SSHMode chooses what an SSH result means.
//
//	SSHLocal: what this machine's ssh (with its config) would negotiate.
//	          Post-quantum only if that algorithm is ML-KEM or sntrup.
//	SSHOffer: whether the server offers a post-quantum algorithm at all
//	          (a server-side scoreboard; labeled "offers").
var SSHMode = SSHLocal

const (
	SSHLocal = "local"
	SSHOffer = "offer"
)

// localSSHKex returns the KexAlgorithms this machine's ssh would send to
// host:port, from `ssh -G` (user config, system config and defaults). Nil
// when ssh is not installed.
var localSSHKex = func(host string, port int) []string {
	out, err := exec.Command("ssh", "-G", "-p", strconv.Itoa(port), host).Output()
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "kexalgorithms "); ok {
			return strings.Split(strings.TrimSpace(v), ",")
		}
	}
	return nil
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
				return decideSSH(res, k.KexAlgs)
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

// decideSSH fills an SSH result from the server's KexAlgorithms.
func decideSSH(res Result, server []string) Result {
	offered := ""
	for _, alg := range server {
		if sshkex.PQKex[alg] {
			offered = alg
			break
		}
	}
	res.ServerOffersPQ = offered != ""
	if SSHMode == SSHOffer {
		if offered != "" {
			res.PQ, res.Group, res.Detail = true, offered, "server offers post-quantum"
		} else {
			if len(server) > 0 {
				res.Group = server[0]
			}
			res.Detail = "server offers no post-quantum key exchange"
		}
		return res
	}
	client := localSSHKex(res.Host, res.Port)
	if client == nil {
		res.Group = offered
		if offered != "" {
			res.Detail = "server offers post-quantum; no local ssh to check what you would negotiate"
		} else {
			res.Detail = "server offers no post-quantum key exchange"
		}
		return res
	}
	alg, ok := sshkex.Negotiate(client, server)
	if !ok {
		res.Detail = "no common key exchange with your ssh"
		return res
	}
	res.Group = alg
	switch {
	case sshkex.PQKex[alg]:
		res.PQ, res.Detail = true, "post-quantum with your ssh config"
	case offered != "":
		res.Detail = "server offers " + offered + " but your ssh picks " + alg + "; add KexAlgorithms ^mlkem768x25519-sha256"
	default:
		res.Detail = "server offers no post-quantum key exchange"
	}
	return res
}
