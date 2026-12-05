//go:build linux

package config

import (
	"fmt"
	"syscall"
)

// CheckDataDirFilesystem ensures the SQLite WAL directory is not mounted on NFS/SMB/CIFS.
func CheckDataDirFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs %q: %w", dir, err)
	}
	if isNetworkFSType(int64(st.Type)) {
		return fmt.Errorf("%w: fs type 0x%x at %s", ErrUnsafeNetworkStorage, st.Type, dir)
	}
	return nil
}
