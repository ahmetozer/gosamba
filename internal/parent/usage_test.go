package parent

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/config"
	"github.com/ahmetozer/gosamba/internal/smb2"
)

const testMiB = 1 << 20

func fill(t *testing.T, path string, size int) {
	t.Helper()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i) | 1 // no holes
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// reportedSize asks for the size of a share's disk in both ways that clients use.
func reportedSize(t *testing.T, share config.ShareConfig) (total, free uint64) {
	t.Helper()
	o := &Open{Tree: &Tree{Share: share}}
	full, ok := encodeFsInfo(smb2.FileFsFullSizeInformation, o)
	if !ok {
		t.Fatal("no FileFsFullSizeInformation")
	}
	unit := uint64(binary.LittleEndian.Uint32(full[24:])) * uint64(binary.LittleEndian.Uint32(full[28:]))
	total, free = binary.LittleEndian.Uint64(full)*unit, binary.LittleEndian.Uint64(full[8:])*unit
	short, ok := encodeFsInfo(smb2.FileFsSizeInformation, o)
	if !ok {
		t.Fatal("no FileFsSizeInformation")
	}
	unit = uint64(binary.LittleEndian.Uint32(short[16:])) * uint64(binary.LittleEndian.Uint32(short[20:]))
	if total2 := binary.LittleEndian.Uint64(short) * unit; total2 != total {
		t.Errorf("the two answers differ: %d and %d", total, total2)
	}
	return total, free
}

func TestTimeMachine_ReportedSize(t *testing.T) {
	dir := t.TempDir()
	diskTotal, diskFree := reportedSize(t, config.ShareConfig{Path: dir, TimeMachine: true})
	if diskFree < 8*testMiB {
		t.Skip("not enough space")
	}
	fill(t, filepath.Join(dir, "a"), testMiB)
	share := config.ShareConfig{Path: dir, TimeMachine: true, TimeMachineMaxSize: 4 * testMiB}
	total, free := reportedSize(t, share)
	if total != 4*testMiB {
		t.Errorf("total %d, want 4 MiB", total)
	}
	if free > 3*testMiB || free < 2*testMiB {
		t.Errorf("free %d, want a little less than 3 MiB", free)
	}

	// A share that holds more than its limit is full, not nearly endless.
	over := t.TempDir()
	fill(t, filepath.Join(over, "a"), 3*testMiB)
	if _, free = reportedSize(t, config.ShareConfig{Path: over, TimeMachine: true, TimeMachineMaxSize: 2 * testMiB}); free != 0 {
		t.Errorf("free %d on a share beyond its limit, want 0", free)
	}

	// The disk itself is smaller than the limit.
	share.TimeMachineMaxSize = 1 << 62
	if total, free = reportedSize(t, share); total != diskTotal || free > diskTotal {
		t.Errorf("total %d, free %d with a disk of %d", total, free, diskTotal)
	}
}

func TestUsageMeter_MeasuresAgainOnlyWhenDue(t *testing.T) {
	dir := t.TempDir()
	fill(t, filepath.Join(dir, "a"), testMiB)
	m := &usageMeter{path: dir}
	before := m.used()
	if before < testMiB || before > 2*testMiB {
		t.Fatalf("used %d, want about 1 MiB", before)
	}
	fill(t, filepath.Join(dir, "b"), testMiB)
	scan := m.scan
	for range 100 {
		if got := m.used(); got != before {
			t.Fatalf("used %d right after a scan, want %d", got, before)
		}
	}
	if m.scan != scan {
		t.Error("the share was measured again at once")
	}
	if idle := time.Until(m.next); idle > usageMinInterval || idle < usageMinInterval/2 {
		t.Errorf("the next scan may start in %v, want %v", idle, usageMinInterval)
	}
	m.next = time.Now()
	if got := m.used(); got < before+testMiB {
		t.Errorf("used %d after the interval, want 1 MiB more than %d", got, before)
	}

	// The disk is not there for a moment, which does not make the share empty.
	before = m.used()
	if err := os.Rename(dir, dir+"-gone"); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir + "-gone")
	m.next = time.Now()
	if got := m.used(); got != before {
		t.Errorf("used %d while the share cannot be read, want %d", got, before)
	}
}

// Counting a large share takes minutes. Queries wait a moment at most and then
// answer with the last result, or at first with what was counted so far.
func TestUsageMeter_LongScan(t *testing.T) {
	m := &usageMeter{scan: &usageScan{started: time.Now().Add(-usageWait), done: make(chan struct{})}}
	m.scan.counted.Store(42)
	start := time.Now()
	for range 10 {
		if got := m.used(); got != 42 {
			t.Fatalf("used %d during the first scan, want what was counted", got)
		}
	}
	m.measured, m.bytes = true, 1000
	if got := m.used(); got != 1000 {
		t.Errorf("used %d during a later scan, want the last result", got)
	}
	if took := time.Since(start); took > usageWait/2 {
		t.Errorf("the queries took %v", took)
	}
}

func TestCountDiskUsage_Links(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	fill(t, filepath.Join(outside, "big"), 4*testMiB)
	fill(t, filepath.Join(dir, "a"), testMiB)
	for _, err := range []error{
		os.Symlink(outside, filepath.Join(dir, "folder")),
		os.Symlink(filepath.Join(outside, "big"), filepath.Join(dir, "file")),
		os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "second name")),
		os.Symlink(dir, filepath.Join(outside, "share")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{dir, filepath.Join(outside, "share")} {
		var total atomic.Uint64
		if err := countDiskUsage(root, func(_ string, info os.FileInfo) { total.Add(uint64(diskBytes(info))) }); err != nil {
			t.Fatal(err)
		}
		if n := total.Load(); n < testMiB || n >= 2*testMiB {
			t.Errorf("%s: %d bytes, want about 1 MiB", root, n)
		}
	}
}
