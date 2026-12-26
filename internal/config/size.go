package config

import (
	"fmt"
	"strconv"
	"strings"
)

// minSize is the smallest size parseSize accepts. Anything below it is a typo,
// and could round down to nothing in the blocks of the filesystem.
const minSize = 1 << 20

// parseSize parses an amount of disk space such as "300G", "1.5T" or "500GiB".
// Units are powers of 1024. The unit is required: "300" would be 300 bytes,
// which nobody means.
func parseSize(s string) (uint64, error) {
	num := strings.ToUpper(strings.TrimSpace(s))
	num = strings.TrimSuffix(strings.TrimSuffix(num, "B"), "I")
	unit := -1
	if num != "" {
		unit = strings.IndexByte("KMGTP", num[len(num)-1])
	}
	if unit < 0 {
		return 0, fmt.Errorf("invalid size %q: want a number and a unit, for example 300G or 2T", s)
	}
	num = strings.TrimSpace(num[:len(num)-1])
	v, err := strconv.ParseFloat(num, 64)
	if err != nil || strings.Trim(num, "0123456789.") != "" {
		return 0, fmt.Errorf("invalid size %q: want a number and a unit, for example 300G or 2T", s)
	}
	v *= float64(uint64(1) << (10 * (unit + 1)))
	if v < minSize || v >= 1<<63 {
		return 0, fmt.Errorf("size %q is out of range: want at least 1M", s)
	}
	return uint64(v), nil
}
