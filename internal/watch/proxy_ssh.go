package watch

import (
	"io"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
)

// serveSSH relays an SSH tunnel and reads both KEXINIT messages, which SSH
// sends in the clear. The bytes are forwarded either way; a parse failure is
// a blind spot, not a dropped connection.
func (p *Proxy) serveSSH(bc *bufferedConn, host string, port int) {
	up, err := p.dial(host, port)
	if err != nil {
		p.add(unseen(host, port, "ssh", "connection failed"))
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
		raw, err := readIdent(bc)
		cch <- idres{raw, err}
		if err == nil {
			_, _ = up.Write(raw)
		}
	}()
	go func() {
		raw, err := readIdent(ub)
		sch <- idres{raw, err}
		if err == nil {
			_, _ = bc.Write(raw)
		}
	}()
	ci := <-cch
	si := <-sch
	if ci.err != nil || si.err != nil {
		p.add(unseen(host, port, "ssh", "SSH identification did not parse"))
		_ = bc.SetDeadline(time.Time{})
		_ = up.SetDeadline(time.Time{})
		splice(p.ctx, bc, ub)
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
		if _, werr := up.Write(cp.raw); werr == nil {
			forwardedClient = true
			_ = up.SetDeadline(time.Now().Add(8 * time.Second))
			payload, raw, err := readPacket(ub)
			sp = pktres{payload, raw, err}
		}
	}
	if cp.err != nil || sp.err != nil {
		p.add(unseen(host, port, "ssh", "SSH key exchange did not parse"))
	} else {
		ck, cerr := sshkex.ParseKEXINIT(cp.payload)
		sk, serr := sshkex.ParseKEXINIT(sp.payload)
		if cerr != nil || serr != nil {
			p.add(unseen(host, port, "ssh", "SSH key exchange did not parse"))
		} else {
			alg, ok := sshkex.Negotiate(ck.KexAlgs, sk.KexAlgs)
			p.add(classifySSH(alg, ok, host, port))
		}
	}
	if !forwardedClient && len(cp.raw) > 0 {
		_, _ = up.Write(cp.raw)
	}
	if len(sp.raw) > 0 {
		_, _ = bc.Write(sp.raw)
	}
	_ = bc.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	splice(p.ctx, bc, ub)
}

func readIdent(bc *bufferedConn) ([]byte, error) {
	buf := make([]byte, 0, 128)
	tmp := []byte{0}
	for {
		_, raw, need, err := sshkex.ParseIdent(buf)
		if err != nil {
			return nil, err
		}
		if !need {
			if len(raw) < len(buf) {
				bc.PushFront(buf[len(raw):])
			}
			return append([]byte(nil), raw...), nil
		}
		if _, err := io.ReadFull(bc, tmp); err != nil {
			return nil, err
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
			return nil, nil, io.ErrUnexpectedEOF
		}
		if rerr != nil {
			return nil, nil, rerr
		}
	}
}
