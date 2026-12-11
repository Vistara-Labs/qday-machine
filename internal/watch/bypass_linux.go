//go:build linux

package watch

import (
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func directAvailable() bool { return true }

// directKeys returns inode keys for established sockets in pgid.
// Loopback sockets, including the connection to the local proxy, are ignored.
func directKeys(pgid, proxyPort int) (tcp, udp []string) {
	inodes := map[string]bool{}
	for _, pid := range pidsInGroup(pgid) {
		for _, ino := range socketInodes(pid) {
			inodes[ino] = true
		}
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	tcp = append(tcp, matchProc("/proc/net/tcp", inodes, proxyPort, false)...)
	tcp = append(tcp, matchProc("/proc/net/tcp6", inodes, proxyPort, false)...)
	udp = append(udp, matchProc("/proc/net/udp", inodes, proxyPort, true)...)
	udp = append(udp, matchProc("/proc/net/udp6", inodes, proxyPort, true)...)
	return tcp, udp
}

func pidsInGroup(pgid int) []int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if pg, ok := processGroup(pid); ok && pg == pgid {
			out = append(out, pid)
		}
	}
	return out
}

func processGroup(pid int) (int, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	i := strings.LastIndex(string(b), ")")
	if i < 0 || i+2 >= len(b) {
		return 0, false
	}
	fields := strings.Fields(string(b[i+2:]))
	// state, ppid, pgrp
	if len(fields) < 3 {
		return 0, false
	}
	pg, err := strconv.Atoi(fields[2])
	if err != nil {
		return 0, false
	}
	return pg, true
}

func socketInodes(pid int) []string {
	dir := "/proc/" + strconv.Itoa(pid) + "/fd"
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		link, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			out = append(out, link[len("socket:["):len(link)-1])
		}
	}
	return out
}

func matchProc(path string, inodes map[string]bool, proxyPort int, udp443 bool) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	lines := strings.Split(string(b), "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		// sl local rem st tx:rx tr:when retrnsmt uid timeout inode
		if len(f) < 10 {
			continue
		}
		inode := f[9]
		if !inodes[inode] {
			continue
		}
		ip, port, ok := parseProcAddr(f[2])
		if !ok || port == 0 || ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if udp443 {
			if port != 443 {
				continue
			}
			out = append(out, "u:"+inode)
			continue
		}
		if port == proxyPort && ip.IsLoopback() {
			continue
		}
		out = append(out, "t:"+inode)
	}
	return out
}

// parseProcAddr parses a /proc/net/tcp address: hex IP (little-endian words)
// and a hex port, joined by ':'.
func parseProcAddr(s string) (net.IP, int, bool) {
	host, portStr, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	p, err := strconv.ParseUint(portStr, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return nil, 0, false
	}
	switch len(raw) {
	case 4:
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]), int(p), true
	case 16:
		ip := make(net.IP, 16)
		for i := 0; i < 4; i++ {
			ip[i*4+0] = raw[i*4+3]
			ip[i*4+1] = raw[i*4+2]
			ip[i*4+2] = raw[i*4+1]
			ip[i*4+3] = raw[i*4+0]
		}
		return ip, int(p), true
	default:
		return nil, 0, false
	}
}
