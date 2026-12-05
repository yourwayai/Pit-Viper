package config

import "testing"

func TestLoadFromEnvDefaultsAndOverrides(t *testing.T) {
	t.Setenv("PITVIPER_LISTEN", "")
	t.Setenv("PITVIPER_DATA_DIR", "")
	t.Setenv("PITVIPER_MASTER_KEY", "")

	def := LoadFromEnv()
	if def.ListenAddr != "127.0.0.1:8080" || def.DataDir != "./data" {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	t.Setenv("PITVIPER_LISTEN", ":9090")
	t.Setenv("PITVIPER_DATA_DIR", "/var/lib/pit-viper")
	t.Setenv("PITVIPER_MASTER_KEY", "abc")

	cfg := LoadFromEnv()
	if cfg.ListenAddr != ":9090" || cfg.DataDir != "/var/lib/pit-viper" || cfg.MasterKeyHex != "abc" {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
}

func TestIsNetworkFSType(t *testing.T) {
	for _, magic := range []int64{nfsSuperMagic, smbSuperMagic, cifsMagicNumber, smb2MagicNumber} {
		if !isNetworkFSType(magic) {
			t.Fatalf("expected 0x%x to be rejected as network fs", magic)
		}
	}

	// ext4 (0xef53), tmpfs (0x01021994), xfs (0x58465342) must be allowed.
	for _, localMagic := range []int64{0xef53, 0x01021994, 0x58465342} {
		if isNetworkFSType(localMagic) {
			t.Fatalf("expected local fs 0x%x to be allowed", localMagic)
		}
	}
}

func TestCheckDataDirFilesystemLocalTemp(t *testing.T) {
	if err := CheckDataDirFilesystem(t.TempDir()); err != nil {
		t.Fatalf("expected local temp dir to pass check, got %v", err)
	}
}
