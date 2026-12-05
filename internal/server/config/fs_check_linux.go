//go:build linux

package config

import (
	"fmt"
	"syscall"
)

const (
	nfsSuperMagic   int64 = 0x6969
	smbSuperMagic   int64 = 0x517b
	cifsMagicNumber int64 = 0xff534d42
	smb2MagicNumber int64 = 0xfe534d42
)

// CheckDataDirFilesystem ensures the SQLite WAL directory is not mounted on NFS/SMB/CIFS.
func CheckDataDirFilesystem(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs %q: %w", dir, err)
	}
	switch int64(st.Type) {
	case nfsSuperMagic, smbSuperMagic, cifsMagicNumber, smb2MagicNumber:
		return fmt.Errorf("%w: fs type 0x%x at %s", ErrUnsafeNetworkStorage, st.Type, dir)
	default:
		return nil
	}
}
