package parent

import (
	"io/fs"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ahmetozer/gosamba/internal/config"
)

const (
	// A share is measured again when a client asks and the last result is
	// older than usageIdleFactor times what measuring took, within these
	// bounds. That keeps the disk free for the backup itself: a scan that took
	// 30 seconds is not repeated for 10 minutes.
	usageIdleFactor  = 20
	usageMinInterval = time.Minute
	usageMaxInterval = time.Hour

	// usageWait is how long after the start of a scan queries wait for its
	// result, before they answer with the previous one.
	usageWait = 2 * time.Second
)

// usageMeter knows how much disk space a share takes up. A backup consists of
// many thousand files, so it does not count them for every query but answers
// with the last result, and counts again in the background.
//
// While the first scan is running it answers with what was counted so far. That
// shows a client too much free space for a while. The opposite would be worse:
// Time Machine deletes old backups when it thinks that the disk is full.
type usageMeter struct {
	path string

	mu       sync.Mutex
	scan     *usageScan // the latest one, possibly still running
	measured bool       // whether bytes is the result of a complete scan
	bytes    uint64
	next     time.Time // when another scan may start
}

type usageScan struct {
	started time.Time
	done    chan struct{}
	counted atomic.Uint64
}

// refresh starts a scan if one is due, and returns the latest.
func (m *usageMeter) refresh() *usageScan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.scan != nil {
		select {
		case <-m.scan.done:
		default:
			return m.scan // still running
		}
		if time.Now().Before(m.next) {
			return m.scan
		}
	}
	m.scan = &usageScan{started: time.Now(), done: make(chan struct{})}
	go m.run(m.scan)
	return m.scan
}

func (m *usageMeter) run(s *usageScan) {
	err := countDiskUsage(m.path, &s.counted)
	idle := min(max(usageIdleFactor*time.Since(s.started), usageMinInterval), usageMaxInterval)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		m.bytes, m.measured = s.counted.Load(), true
	}
	m.next = time.Now().Add(idle)
	close(s.done)
}

// used returns the size of the share in bytes.
func (m *usageMeter) used() uint64 {
	s := m.refresh()
	if wait := time.Until(s.started.Add(usageWait)); wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-s.done:
		case <-t.C:
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.measured {
		return s.counted.Load()
	}
	return m.bytes
}

// countDiskUsage adds the space allocated for everything below root to total as
// it goes. Files that vanish or cannot be read are left out; only a root that
// cannot be read is an error. Symlinks count for themselves, not their target.
func countDiskUsage(root string, total *atomic.Uint64) error {
	root, err := filepath.EvalSymlinks(root) // WalkDir does not follow it
	if err != nil {
		return err
	}
	type inode struct{ dev, ino uint64 }
	linked := make(map[inode]struct{}) // files with several names count once
	return filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if st.Nlink > 1 && !e.IsDir() {
			id := inode{uint64(st.Dev), st.Ino}
			if _, seen := linked[id]; seen {
				return nil
			}
			linked[id] = struct{}{}
		}
		total.Add(uint64(st.Blocks) * 512)
		return nil
	})
}

// usageTable holds the meter of every share that needs one, by path.
type usageTable struct {
	mu     sync.Mutex
	byPath map[string]*usageMeter
}

// sharedUsage serves every connection of the process, so that they share the
// scans. With a process per connection each has to measure for itself.
var sharedUsage usageTable

func (t *usageTable) meter(path string) *usageMeter {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.byPath[path]
	if m == nil {
		if t.byPath == nil {
			t.byPath = make(map[string]*usageMeter)
		}
		m = &usageMeter{path: path}
		t.byPath[path] = m
	}
	return m
}

// MeasureShares starts measuring the shares that have a size limit, so that the
// result is there when the first client asks. It does not wait for it.
func MeasureShares(shares []config.ShareConfig) {
	for _, s := range shares {
		if s.TimeMachineMaxSize != 0 {
			sharedUsage.meter(s.Path).refresh()
		}
	}
}
