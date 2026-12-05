//go:build !linux

package config

import "os"

// CheckDataDirFilesystem verifies the data directory exists on non-Linux hosts.
func CheckDataDirFilesystem(dir string) error {
	_, err := os.Stat(dir)
	return err
}
