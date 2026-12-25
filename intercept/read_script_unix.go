//go:build unix

package intercept

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// readScript opens path with O_NOFOLLOW and verifies (dev, ino) before and
// after reading so a symlink or concurrent file swap cannot bypass review.
func readScript(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, fmt.Errorf("拒绝读取符号链接脚本（防 TOCTOU 替换）")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var stBefore syscall.Stat_t
	if err := syscall.Fstat(fd, &stBefore); err != nil {
		return nil, err
	}
	if stBefore.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("不是普通文件")
	}
	if stBefore.Size > maxReviewScriptBytes {
		return nil, fmt.Errorf("脚本超过完整快照限制（1 MiB）")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReviewScriptBytes+1))
	if err != nil {
		return nil, err
	}
	var stPath syscall.Stat_t
	if err := syscall.Lstat(path, &stPath); err != nil {
		return nil, fmt.Errorf("脚本读取后校验失败（文件可能已被替换）: %w", err)
	}
	if stPath.Dev != stBefore.Dev || stPath.Ino != stBefore.Ino {
		return nil, fmt.Errorf("脚本在审查读取期间发生 inode 变更（疑似 TOCTOU 替换）")
	}
	return raw, nil
}
