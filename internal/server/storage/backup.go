package storage

import (
	"context"
	"fmt"
	"os"
)

// BackupToTempFile creates a consistent online SQLite snapshot using VACUUM INTO.
// Callers are responsible for removing the returned file path after streaming it.
func (s *Store) BackupToTempFile(ctx context.Context) (string, error) {
	f, err := os.CreateTemp("", "pit-viper-backup-*.db")
	if err != nil {
		return "", fmt.Errorf("allocate backup temp path: %w", err)
	}
	backupPath := f.Name()
	_ = f.Close()
	// VACUUM INTO requires the target path not to exist yet.
	_ = os.Remove(backupPath)

	if _, err := s.readDB.ExecContext(ctx, `VACUUM INTO ?`, backupPath); err != nil {
		_ = os.Remove(backupPath)
		return "", fmt.Errorf("vacuum into backup: %w", err)
	}
	return backupPath, nil
}
