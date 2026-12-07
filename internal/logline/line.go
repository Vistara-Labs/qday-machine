package logline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Line is one gate decision. Every on-screen count is computed from these.
type Line struct {
	Time     string `json:"time"`
	Dest     string `json:"dest"`
	SNI      string `json:"sni"`
	Protocol string `json:"protocol"`
	Group    string `json:"group"`
	GroupID  string `json:"group_id,omitempty"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
}

// Logger appends JSON lines. Writes shorter than PIPE_BUF are also
// serialised by mu so a reader never sees a torn line.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f}, nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

func (l *Logger) Log(line Line) error {
	if line.Time == "" {
		line.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(line)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(b); err != nil {
		return err
	}
	return l.f.Sync()
}

func ReadAll(path string) ([]Line, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []Line
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var line Line
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// FormatLine renders one log line for the ledger. It does not invent counts.
func FormatLine(l Line) string {
	dest := l.SNI
	if dest == "" {
		dest = l.Dest
	}
	if dest == "" {
		dest = "-"
	}
	group := l.Group
	if group == "" {
		group = "unknown"
	}
	switch l.Verdict {
	case "kill":
		if strings.HasPrefix(l.Reason, "classical-only key exchange") {
			return fmt.Sprintf("%s: negotiated %s, classical-only, killed", dest, group)
		}
		return fmt.Sprintf("%s: %s", dest, l.Reason)
	case "classical":
		if strings.Contains(l.Reason, "classical-only key exchange") {
			return fmt.Sprintf("%s: negotiated %s, classical-only, logged (observe)", dest, group)
		}
		return fmt.Sprintf("%s: %s", dest, l.Reason)
	case "allow":
		if l.Protocol == "tunnel-last-hop" {
			return fmt.Sprintf("%s: last hop negotiated %s, post-quantum", dest, group)
		}
		return fmt.Sprintf("%s: negotiated %s, post-quantum, allowed", dest, group)
	case "tunnel":
		return fmt.Sprintf("%s: PQ tunnel (%s); last hop logged separately and labeled", dest, group)
	case "labeled-classical":
		return fmt.Sprintf("%s: last hop negotiated %s, classical, labeled", dest, group)
	default:
		return fmt.Sprintf("%s: %s (%s)", dest, l.Reason, l.Verdict)
	}
}
