package watch

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// ConnectStdio is the hidden `qday connect-stdio` helper used as an ssh
// ProxyCommand. Errors are generic: a dial error would contain an address.
func ConnectStdio(args []string) int {
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: qday connect-stdio <proxy-host:port> <host> <port>")
		return 2
	}
	if err := StdioTunnel(args[0], args[1], args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "qday connect-stdio:", err)
		return 1
	}
	return 0
}

// StdioTunnel dials the local CONNECT proxy and splices the tunnel to
// stdin/stdout. `qday watch` points git's ssh at `qday connect-stdio`.
func StdioTunnel(proxyAddr, host, port string) error {
	return stdioTunnel(proxyAddr, host, port, os.Stdin, os.Stdout)
}

func stdioTunnel(proxyAddr, host, port string, in io.Reader, out io.Writer) error {
	if !loopbackProxy(proxyAddr) {
		return errors.New("refusing a proxy that is not on localhost")
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	c, err := d.Dial("tcp", proxyAddr)
	if err != nil {
		return errors.New("proxy connection failed")
	}
	defer c.Close()
	host = strings.Trim(host, "[]")
	authority := net.JoinHostPort(host, port)
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		return errors.New("proxy connection failed")
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200") {
		return errors.New("proxy refused the tunnel")
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return errors.New("proxy connection failed")
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if n := br.Buffered(); n > 0 {
		extra := make([]byte, n)
		if _, err := io.ReadFull(br, extra); err != nil {
			return errors.New("proxy connection failed")
		}
		if _, err := out.Write(extra); err != nil {
			return err
		}
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(c, in)
		closeWrite(c)
		close(done)
	}()
	_, _ = io.Copy(out, br)
	<-done
	return nil
}
