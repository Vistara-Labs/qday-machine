package scan

import "testing"

func TestListSizeAndCap(t *testing.T) {
	if len(DevEndpoints) < 100 {
		t.Fatalf("dev list has %d hosts, want at least 100", len(DevEndpoints))
	}
	seen := map[string]bool{}
	for _, h := range DevEndpoints {
		if seen[h] {
			t.Fatalf("duplicate %s", h)
		}
		seen[h] = true
		if h == "" || h[0] == '/' {
			t.Fatalf("bad host %q", h)
		}
	}
	if MaxConcurrency != 32 {
		t.Fatalf("cap %d", MaxConcurrency)
	}
}
