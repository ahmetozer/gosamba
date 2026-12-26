package parent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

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

	// Writes are refused only when a share is this part of its limit beyond it.
	// Clients see a full disk before, and a backup can still write the small
	// files that it needs to end cleanly.
	usageSlack = 64

	// usageStep is how much is written to a file before its size on disk is
	// looked up. Asking for every small WRITE would slow them down.
	usageStep = 1 << 20

	// usageRecheck is how old the count of a full share gets, at least, before
	// a refused write starts another. Someone may have made room outside this
	// server.
	usageRecheck = 10 * time.Second

	usageBlock = 4096
)

// usageMeter knows how much disk space a share takes up. A backup consists of
// many thousand files, so it does not count them for every query. It counts them
// now and then in the background and keeps the result up to date with what this
// server writes and deletes. What it misses, such as changes by other programs,
// growing folders and streams, lasts until the next scan.
//
// While the first scan is running it answers with what was counted so far. That
// shows a client too much free space for a while. The opposite would be worse:
// Time Machine deletes old backups when it thinks that the disk is full.
type usageMeter struct {
	path  string
	limit uint64

	// full says that writes are refused. See judge.
	full atomic.Bool

	mu       sync.Mutex
	scan     *usageScan // the latest one, possibly still running
	measured bool       // whether bytes comes from a complete scan
	bytes    int64
	counted  time.Time // when the last complete scan started
	over     time.Time // when bytes went beyond the limit; zero if it is not
	failed   bool      // whether the latest scan could not read the share
	next     time.Time // when another scan may start
	recheck  time.Time // when a refused write may start one
	files    map[fileKey]*fileUsage
}

type usageScan struct {
	started time.Time
	done    chan struct{}
	counted atomic.Uint64

	// at is how far the scan is. Changes to what it has passed are added to
	// missed, and it finds the others itself. A folder's names are read at once,
	// so it does not find the files in created. Guarded by usageMeter.mu.
	at      string
	missed  int64
	created map[string]struct{}
}

// fileUsage is a file that some handle can write to.
type fileUsage struct {
	meter     *usageMeter
	key       fileKey
	unsettled atomic.Int64 // bytes written since the last settle

	// Guarded by usageMeter.mu.
	refs  int
	bytes int64 // what the meter has counted for the file
	gone  bool  // it was deleted, so its space no longer counts
}

func (s *usageScan) running() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// refresh starts a scan if one is due, and returns the latest.
func (m *usageMeter) refresh() *usageScan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.scan == nil || !m.scan.running() && !time.Now().Before(m.next) {
		m.start()
	}
	return m.scan
}

// start starts a scan. The caller holds mu, and none may be running.
func (m *usageMeter) start() {
	m.scan = &usageScan{started: time.Now(), done: make(chan struct{}), created: make(map[string]struct{})}
	go m.run(m.scan)
}

func (m *usageMeter) run(s *usageScan) {
	err := errors.New("the scan did not finish")
	func() {
		// Requests wait for the end of the scan.
		defer contain(nil, "a scan of a share", nil)
		err = scanDisk(m.path, func(path string, info os.FileInfo) { m.passed(s, path, info) })
	}()
	took := time.Since(s.started)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failed = err != nil
	if err == nil {
		m.bytes, m.measured, m.counted = int64(s.counted.Load())+s.missed, true, s.started
		if m.over.IsZero() {
			m.over = s.started
		}
	}
	m.next = time.Now().Add(min(max(usageIdleFactor*took, usageMinInterval), usageMaxInterval))
	m.recheck = time.Now().Add(max(2*took, usageRecheck))
	s.created = nil
	close(s.done)
	m.judge()
}

// passed adds one file or folder to a running scan.
func (m *usageMeter) passed(s *usageScan, path string, info os.FileInfo) {
	bytes := diskBytes(info)
	ino, dev := unixInodeAndDev(info)
	m.mu.Lock()
	defer m.mu.Unlock()
	s.at = path
	s.counted.Add(uint64(bytes))
	// Writes that are not settled yet are in this count already.
	if f := m.files[fileKey{dev: dev, ino: ino}]; f != nil && !f.gone {
		f.bytes = bytes
	}
}

// judge decides whether the share is full. The count can be wrong, and a backup
// that is told so for no reason fails. So the first time that the count goes
// beyond the limit only starts a scan, and writes go on until a scan that started
// after that says the same. The caller holds mu.
func (m *usageMeter) judge() {
	if m.limit == 0 || !m.measured || uint64(max(m.bytes, 0)) < m.limit+m.limit/usageSlack {
		m.over = time.Time{}
		m.full.Store(false)
		return
	}
	if m.over.IsZero() {
		m.over = time.Now()
	}
	if !m.counted.Before(m.over) {
		m.full.Store(true)
	} else if !m.scan.running() && (!m.failed || !time.Now().Before(m.next)) {
		m.start()
	}
}

// change adds to the count what happened to a file. The caller holds mu.
func (m *usageMeter) change(path string, bytes int64) {
	if bytes == 0 {
		return
	}
	if s := m.scan; s != nil && s.running() {
		if _, ok := s.created[path]; ok || walkOrder(path, s.at) <= 0 {
			s.missed += bytes
		}
	}
	m.bytes += bytes
	m.judge()
}

// replaced tells that a file or folder was created (was is nil), truncated, or
// deleted (now is nil).
func (m *usageMeter) replaced(path string, was, now os.FileInfo) {
	info := now
	if now == nil {
		info = was
	}
	ino, dev := unixInodeAndDev(info)
	have, want := diskBytes(was), diskBytes(now)
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.scan; was == nil && s != nil && s.running() && walkOrder(filepath.Dir(path), s.at) <= 0 {
		s.created[path] = struct{}{}
	}
	if f := m.files[fileKey{dev: dev, ino: ino}]; f != nil {
		if f.gone {
			return
		}
		have, f.bytes, f.gone = f.bytes, want, now == nil
	}
	m.change(path, want-have)
}

// open registers a handle that can write to the file.
func (m *usageMeter) open(info os.FileInfo) *fileUsage {
	m.refresh()
	ino, dev := unixInodeAndDev(info)
	key := fileKey{dev: dev, ino: ino}
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[key]
	if f == nil {
		if m.files == nil {
			m.files = make(map[fileKey]*fileUsage)
		}
		f = &fileUsage{meter: m, key: key, bytes: diskBytes(info)}
		m.files[key] = f
	}
	f.refs++
	return f
}

// settle corrects the count by what the file takes up now.
func (f *fileUsage) settle(path string, now os.FileInfo) {
	f.meter.mu.Lock()
	defer f.meter.mu.Unlock()
	if f.gone {
		return
	}
	want := diskBytes(now)
	if want > f.bytes {
		// XFS reserves space behind the end of a growing file and gives it back
		// when the file is closed.
		want = max(f.bytes, min(want, blockEnd(now.Size())))
	}
	change := want - f.bytes
	f.bytes = want
	f.meter.change(path, change)
}

func (f *fileUsage) close() {
	f.meter.mu.Lock()
	defer f.meter.mu.Unlock()
	if f.refs--; f.refs == 0 {
		delete(f.meter.files, f.key)
	}
}

// settleUsage tells the meter what o's file takes up. info is what the caller
// knows about the file already, or nil.
func (o *Open) settleUsage(info os.FileInfo) {
	if o.usage == nil {
		return
	}
	if info == nil {
		var err error
		if info, err = o.File.Stat(); err != nil {
			return
		}
	}
	o.usage.settle(o.path(), info)
}

// closeUsage is settleUsage for the end of the handle, before the descriptor is
// closed: until then no other file can get the inode number.
func (o *Open) closeUsage(info os.FileInfo) {
	if o.usage != nil {
		o.settleUsage(info)
		o.usage.close()
		o.usage = nil
	}
}

// written counts what a WRITE or a copy put into the file.
func (o *Open) written(n int64) {
	if u := o.usage; u != nil && u.unsettled.Add(n) >= usageStep {
		u.unsettled.Store(0)
		o.settleUsage(nil)
	}
}

// room fails with ENOSPC if the share is full and a write to this range needs
// more space. Space that the file has already can always be written, or a client
// could not finish a backup or delete old ones from an image.
func (o *Open) room(offset, length uint64) error {
	if o.usage == nil || !o.usage.meter.full.Load() || length == 0 {
		return nil
	}
	info, err := o.File.Stat()
	if err != nil {
		return err
	}
	if end := offset + length; end >= offset && end <= uint64(blockEnd(info.Size())) {
		start := int64(offset) &^ (usageBlock - 1)
		hole, err := unix.Seek(int(o.File.Fd()), start, unix.SEEK_HOLE)
		if err != nil { // a filesystem without holes
			return nil
		}
		if hole > start && uint64(blockEnd(hole)) >= end {
			return nil
		}
	}
	return o.usage.meter.refuse()
}

// roomToExtend is room for a new end of the file.
func (o *Open) roomToExtend(size int64) error {
	if o.usage == nil || !o.usage.meter.full.Load() {
		return nil
	}
	info, err := o.File.Stat()
	if err != nil || size <= blockEnd(info.Size()) {
		return err
	}
	return o.usage.meter.refuse()
}

// refuse returns ENOSPC, and makes sure that this does not go on for long if the
// share has room again.
func (m *usageMeter) refuse() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.full.Load() {
		return nil
	}
	if !m.scan.running() && !time.Now().Before(m.recheck) {
		m.start()
	}
	return syscall.ENOSPC
}

// diskBytes is the space allocated for a file, 0 for nil.
func diskBytes(info os.FileInfo) int64 {
	if info != nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			return st.Blocks * 512
		}
	}
	return 0
}

// isLastName reports whether deleting a name of the object frees its space.
func isLastName(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (info.IsDir() || st.Nlink <= 1)
}

// blockEnd rounds an offset up to the end of its block.
func blockEnd(offset int64) int64 {
	return (offset + usageBlock - 1) &^ (usageBlock - 1)
}

// walkOrder compares two paths by when filepath.WalkDir gets to them.
func walkOrder(a, b string) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			switch filepath.Separator {
			case rune(a[i]):
				return -1
			case rune(b[i]):
				return 1
			}
			return int(a[i]) - int(b[i])
		}
	}
	return len(a) - len(b)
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
		return uint64(max(int64(s.counted.Load())+s.missed, 0))
	}
	return uint64(max(m.bytes, 0))
}

// scanDisk is indirected so that a test can make it fail.
var scanDisk = countDiskUsage

// countDiskUsage calls add for root and for everything below it that takes up
// space. Files that vanish or cannot be read are left out; only a root that
// cannot be read is an error. Symlinks count for themselves, not their target.
func countDiskUsage(root string, add func(path string, info os.FileInfo)) error {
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
		add(path, info)
		return nil
	})
}

// usageTable holds the meter of every share that needs one. Shares with the same
// path and different limits each have their own.
type usageTable struct {
	mu     sync.Mutex
	meters map[usageKey]*usageMeter
}

type usageKey struct {
	path  string
	limit uint64
}

// sharedUsage serves every connection of the process, so that they share the
// scans. With a process per connection each has to measure for itself, and learns
// from its next scan what the others wrote.
var sharedUsage usageTable

// meter returns the meter of a share as realShare returns it, or nil if the share
// has no limit.
func (t *usageTable) meter(share config.ShareConfig) *usageMeter {
	if share.TimeMachineMaxSize == 0 {
		return nil
	}
	key := usageKey{share.Path, share.TimeMachineMaxSize}
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.meters[key]
	if m == nil {
		if t.meters == nil {
			t.meters = make(map[usageKey]*usageMeter)
		}
		m = &usageMeter{path: key.path, limit: key.limit}
		t.meters[key] = m
	}
	return m
}

// MeasureShares starts measuring the shares that have a size limit, so that the
// result is there when the first client asks. It does not wait for it.
func MeasureShares(shares []config.ShareConfig) {
	for _, s := range shares {
		if m := sharedUsage.meter(realShare(s)); m != nil {
			m.refresh()
		}
	}
}
