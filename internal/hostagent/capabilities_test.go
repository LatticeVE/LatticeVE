package hostagent

import (
	"math"
	"strings"
	"testing"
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
