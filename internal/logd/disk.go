package logd

import (
	"fmt"
	"syscall"
)

// DiskUsagePercent reports filesystem blocks unavailable to an unprivileged
// writer at path. Reserved blocks count as used so the watermark is
// conservative.
func DiskUsagePercent(path string) (float64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, fmt.Errorf("stat filesystem for %s: %w", path, err)
	}
	if stat.Blocks == 0 {
		return 0, nil
	}
	used := stat.Blocks
	if stat.Bavail <= stat.Blocks {
		used = stat.Blocks - stat.Bavail
	} else {
		used = 0
	}
	return float64(used) * 100 / float64(stat.Blocks), nil
}

// DiskFreeBytes reports blocks available to an unprivileged writer at path.
func DiskFreeBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, fmt.Errorf("stat filesystem for %s: %w", path, err)
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

func diskWatermarkExceeded(percent float64, watermark int) bool {
	if watermark <= 0 {
		return false
	}
	return percent >= float64(watermark)
}
