package parent

import (
	"syscall"

	"github.com/ahmetozer/gosamba/internal/config"
)

// fsStats reports the underlying filesystem capacity for path. Returns
// reasonable defaults if Statfs fails (so query-info never errors out).
func fsStats(path string) (totalUnits, freeUnits uint64, sectorsPerUnit, bytesPerSector uint32) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		// Fallback: 1 TiB / 1 TiB.
		return 1 << 30, 1 << 30, 1, 4096
	}
	bs := uint32(st.Bsize)
	if bs == 0 {
		bs = 4096
	}
	return st.Blocks, st.Bavail, 1, bs
}

// shareStats is fsStats for what a share's clients are shown: for a share with
// a time_machine_max_size, a disk of that size filled with what the share holds.
// The filesystem's own limits still apply where they are lower.
func shareStats(share config.ShareConfig) (totalUnits, freeUnits uint64, sectorsPerUnit, bytesPerSector uint32) {
	total, free, spu, bps := fsStats(share.Path)
	if share.TimeMachineMaxSize == 0 {
		return total, free, spu, bps
	}
	unit := uint64(spu) * uint64(bps)
	limit := share.TimeMachineMaxSize / unit
	used := (sharedUsage.meter(share.Path).used() + unit - 1) / unit
	return min(total, limit), min(free, limit-min(limit, used)), spu, bps
}
