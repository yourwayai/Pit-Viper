// Package config loads server runtime settings and verifies safe local filesystem storage.
package config

import (
	"errors"
	"os"
)

// ErrUnsafeNetworkStorage is returned when PITVIPER_DATA_DIR resides on NFS/SMB/CIFS.
var ErrUnsafeNetworkStorage = errors.New("sqlite data directory must not reside on a network filesystem (NFS/SMB/CIFS)")

// Config holds server startup configuration.
type Config struct {
	ListenAddr    string
	DataDir       string
	MasterKeyHex  string
	AdminPassword string
}

// LoadFromEnv loads server configuration from environment variables with secure defaults.
func LoadFromEnv() Config {
	listen := os.Getenv("PITVIPER_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	dataDir := os.Getenv("PITVIPER_DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	return Config{
		ListenAddr:    listen,
		DataDir:       dataDir,
		MasterKeyHex:  os.Getenv("PITVIPER_MASTER_KEY"),
		AdminPassword: os.Getenv("PITVIPER_ADMIN_PASSWORD"),
	}
}
