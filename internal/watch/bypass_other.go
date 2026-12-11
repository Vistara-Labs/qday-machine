//go:build !linux

package watch

import (
	"net"
	"os/exec"
	"strconv"
	"strings"
)

func directAvailable() bool {
	_, err := exec.LookPath("lsof")
	return err == nil
}

// directKeys uses lsof. It returns keys that are not IP addresses by
// themselves; the caller only counts them. Loopback is ignored.
func directKeys(pgid, proxyPort int) (tcp, udp []string) {
	pids := descendantPIDs(pgid)
	if len(pids) == 0 {
		return nil, nil
	}
	for _, pid := range pids {
		out, err := exec.Command("lsof", "-nP", "-i", "-a", "-p", strconv.Itoa(pid), "-F", "Pn").Output()
		if err != nil && len(out) == 0 {
			continue
		}
		proto := ""
		for _, line := range strings.Split(string(out), "\n") {
			if line == "" {
				continue
			}
			switch line[0] {
			case 'P':
				proto = line[1:]
			case 'n':
				if k, kind, ok := lsofName(line[1:], proto, proxyPort); ok {
					if kind == "udp" {
						udp = append(udp, k)
					} else {
						tcp = append(tcp, k)
					}
				}
			}
		}
	}
	return tcp, udp
}

func lsofName(name, proto string, proxyPort int) (key, kind string, ok bool) {
	dest := name
	if i := strings.LastIndex(name, "->"); i >= 0 {
		dest = name[i+2:]
	}
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		return "", "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port == 0 {
		return "", "", false
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return "", "", false
	}
	if ip != nil && port == proxyPort && ip.IsLoopback() {
		return "", "", false
	}
	if strings.EqualFold(proto, "UDP") {
		if port != 443 {
			return "", "", false
		}
		return "u:" + name, "udp", true
	}
	return "t:" + name, "tcp", true
}

func descendantPIDs(root int) []int {
	out, err := exec.Command("ps", "-ax", "-o", "pid=,ppid=").Output()
	if err != nil {
		return []int{root}
	}
	kids := map[int][]int{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		kids[ppid] = append(kids[ppid], pid)
	}
	var pids []int
	var walk func(int)
	walk = func(p int) {
		pids = append(pids, p)
		for _, c := range kids[p] {
			walk(c)
		}
	}
	walk(root)
	if len(pids) == 0 {
		return []int{root}
	}
	return pids
}
