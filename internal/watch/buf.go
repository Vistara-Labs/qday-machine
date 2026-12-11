package watch

import "net"

// bufferedConn lets the proxy parse a handshake and then relay the same
// bytes, including anything already read.
type bufferedConn struct {
	net.Conn
	buf []byte
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

func (b *bufferedConn) Peek(n int) ([]byte, error) {
	for len(b.buf) < n {
		tmp := make([]byte, n-len(b.buf))
		nn, err := b.Conn.Read(tmp)
		if nn > 0 {
			b.buf = append(b.buf, tmp[:nn]...)
		}
		if err != nil {
			return b.buf, err
		}
	}
	return b.buf[:n], nil
}

func (b *bufferedConn) PushFront(d []byte) {
	if len(d) == 0 {
		return
	}
	b.buf = append(append([]byte{}, d...), b.buf...)
}
