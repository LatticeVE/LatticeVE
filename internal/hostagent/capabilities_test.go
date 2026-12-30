package hostagent

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestParseMeminfoBytes(t *testing.T) {
	meminfo := "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    6144000 kB\n"
	total, used, err := parseMeminfoBytes(strings.NewReader(meminfo))
	if err != nil {
		t.Fatalf("parseMeminfoBytes error = %v", err)
	}
	if total != 16384000*1024 {
		t.Fatalf("total = %d, want %d", total, 16384000*1024)
	}
	if used != (16384000-6144000)*1024 {
		t.Fatalf("used = %d, want %d", used, (16384000-6144000)*1024)
	}

	// Fallback to MemFree when MemAvailable is absent.
	total2, used2, err := parseMeminfoBytes(strings.NewReader("MemTotal: 1000 kB\nMemFree: 250 kB\n"))
	if err != nil || total2 != 1000*1024 || used2 != 750*1024 {
		t.Fatalf("fallback got (%d, %d, %v)", total2, used2, err)
	}
}

func TestParseProcStatCPUAndComputePercent(t *testing.T) {
	stat1 := "cpu  1000 0 200 8800 0 0 0 0 0 0\ncpu0 500 0 100 4400 0 0 0 0 0 0\n"
	stat2 := "cpu  1200 0 300 9500 0 0 0 0 0 0\ncpu0 600 0 150 4750 0 0 0 0 0 0\n"
	t1, i1, err := parseProcStatCPU(strings.NewReader(stat1))
	if err != nil {
		t.Fatalf("parseProcStatCPU(1) = %v", err)
	}
	t2, i2, err := parseProcStatCPU(strings.NewReader(stat2))
	if err != nil {
		t.Fatalf("parseProcStatCPU(2) = %v", err)
	}
	// Delta total = 1000, delta idle = 700 -> 30% busy.
	pct := computeCPUPercent(t1, i1, t2, i2)
	if math.Abs(pct-30.0) > 0.001 {
		t.Fatalf("computeCPUPercent = %v, want 30.0", pct)
	}
	if got := computeCPUPercent(100, 50, 100, 50); got != 0 {
		t.Fatalf("equal counters = %v, want 0", got)
	}
	if got := computeCPUPercent(100, 50, 200, 50); got != 100 {
		t.Fatalf("zero idle delta = %v, want 100", got)
	}
}

func TestParseLoadAvg1m(t *testing.T) {
	v, err := parseLoadAvg1m(strings.NewReader("1.42 0.98 0.75 2/314 12345\n"))
	if err != nil {
		t.Fatalf("parseLoadAvg1m error = %v", err)
	}
	if math.Abs(v-1.42) > 0.001 {
		t.Fatalf("load1m = %v, want 1.42", v)
	}
}

func TestLibvirtVersionCacheHysteresis(t *testing.T) {
	var cache libvirtVersionCache
	timeoutErr := errors.New("context deadline exceeded")

	// Initial failure with no cached value returns empty.
	if got := cache.record("", timeoutErr); got != "" {
		t.Fatalf("initial failure = %q, want empty", got)
	}

	// Success populates cache.
	if got := cache.record("Compiled against library: libvirt 12.5.0\n", nil); got != "Compiled against library: libvirt 12.5.0" {
		t.Fatalf("initial success = %q", got)
	}

	// 1st and 2nd consecutive failures preserve cached value.
	if got := cache.record("", timeoutErr); got != "Compiled against library: libvirt 12.5.0" {
		t.Fatalf("failure 1 = %q, want cached", got)
	}
	if got := cache.record("", timeoutErr); got != "Compiled against library: libvirt 12.5.0" {
		t.Fatalf("failure 2 = %q, want cached", got)
	}

	// Recovery resets the failure counter.
	if got := cache.record("libvirt 12.5.0", nil); got != "libvirt 12.5.0" {
		t.Fatalf("recovery = %q, want libvirt 12.5.0", got)
	}
	if got := cache.record("", timeoutErr); got != "libvirt 12.5.0" {
		t.Fatalf("failure 1 after recovery = %q, want cached", got)
	}
	if got := cache.record("", nil); got != "libvirt 12.5.0" {
		t.Fatalf("empty output failure 2 = %q, want cached", got)
	}

	// 3rd consecutive failure clears cache to surface real outage.
	if got := cache.record("", timeoutErr); got != "" {
		t.Fatalf("failure 3 = %q, want empty", got)
	}
}

func TestParseLibvirtProbeTimeout(t *testing.T) {
	got, err := ParseLibvirtProbeTimeout("")
	if err != nil || got != 5*time.Second {
		t.Fatalf("empty = (%v, %v), want (5s, nil)", got, err)
	}
	got, err = ParseLibvirtProbeTimeout("10s")
	if err != nil || got != 10*time.Second {
		t.Fatalf("10s = (%v, %v), want (10s, nil)", got, err)
	}
	for _, bad := range []string{"500ms", "60s", "bad"} {
		if _, err := ParseLibvirtProbeTimeout(bad); err == nil {
			t.Fatalf("ParseLibvirtProbeTimeout(%q) succeeded, want error", bad)
		}
	}
}
