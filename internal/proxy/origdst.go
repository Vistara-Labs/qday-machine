//go:build linux

package proxy

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const soOriginalDst = 80

func originalTCPDest(c net.Conn) (*net.TCPAddr, error) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return nil, errors.New("not a TCP connection")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil, err
	}
	var addr *net.TCPAddr
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		addr, gerr = getsockoptOrigDst(fd)
	}); err != nil {
		return nil, err
	}
	if gerr != nil {
		return nil, gerr
	}
	if local, ok := c.LocalAddr().(*net.TCPAddr); ok && local.Port == addr.Port && local.IP.Equal(addr.IP) {
		return nil, errors.New("original destination is the proxy")
	}
	return addr, nil
}

func getsockoptOrigDst(fd uintptr) (*net.TCPAddr, error) {
	var sa4 syscall.RawSockaddrInet4
	sz := uint32(unsafe.Sizeof(sa4))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(syscall.SOL_IP), soOriginalDst,
		uintptr(unsafe.Pointer(&sa4)), uintptr(unsafe.Pointer(&sz)), 0)
	if errno == 0 && (sa4.Family == syscall.AF_INET || sa4.Addr != [4]byte{}) {
		ip := net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]).To4()
		return &net.TCPAddr{IP: ip, Port: ntohs(sa4.Port)}, nil
	}
	var sa6 syscall.RawSockaddrInet6
	sz = uint32(unsafe.Sizeof(sa6))
	_, _, errno6 := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(syscall.SOL_IPV6), soOriginalDst,
		uintptr(unsafe.Pointer(&sa6)), uintptr(unsafe.Pointer(&sz)), 0)
	if errno6 == 0 && sa6.Family == syscall.AF_INET6 {
		ip := make(net.IP, 16)
		copy(ip, sa6.Addr[:])
		return &net.TCPAddr{IP: ip, Port: ntohs(sa6.Port)}, nil
	}
	if errno != 0 {
		return nil, errno
	}
	return nil, errno6
}

func ntohs(p uint16) int {
	var b [2]byte
	*(*uint16)(unsafe.Pointer(&b[0])) = p
	return int(binary.BigEndian.Uint16(b[:]))
}
